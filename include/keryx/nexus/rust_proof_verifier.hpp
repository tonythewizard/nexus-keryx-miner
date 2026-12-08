#pragma once
#include "keryx/nexus/consensus/pom_v4.hpp"
#include <algorithm>
#include <array>
#include <cstdint>
#include <string_view>
#include <chrono>
#include <cerrno>
#include <csignal>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#ifdef _WIN32
#include "keryx/nexus/platform/windows_process.hpp"
#else
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <spawn.h>
#include <span>
#include <stdexcept>
#include <string>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#endif
#ifndef _WIN32
extern char **environ;
#endif
namespace keryx::nexus {
// One bounded, sequential official verifier. Any transport/validation error is fatal.
class RustProofVerifier {
 public:
  struct Result {double cpu_ms; std::string summary;};
  explicit RustProofVerifier(std::string executable):executable_(std::move(executable)){}
  RustProofVerifier(const RustProofVerifier&)=delete;
  ~RustProofVerifier() {
    reset();
  }
  void reset() noexcept {
#ifdef _WIN32
    process_.reset();
#else
    if(write_>=0){close(write_);write_=-1;}
    if(read_>=0){close(read_);read_=-1;}
    if(pid_>0) {
      int status{};
      bool reaped=false;
      for(int i=0;i<50;++i) {
        auto n=waitpid(pid_,&status,WNOHANG);
        if(n==pid_ || (n<0 && errno==ECHILD)){reaped=true;break;}
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
      }
      if(!reaped) {
        // Only our unreaped child, never a process group or a node process.
        kill(pid_,SIGTERM);
        for(int i=0;i<50;++i) {
          auto n=waitpid(pid_,&status,WNOHANG);
          if(n==pid_ || (n<0 && errno==ECHILD)){reaped=true;break;}
          std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
      }
      if(!reaped) {
        kill(pid_,SIGKILL);
        (void)waitpid(pid_,&status,0);
      }
      pid_=0;
    }
#endif
    failed_=false;
  }
  Result verify(std::span<const std::uint8_t> context,std::span<const std::uint8_t> trace,
                std::span<const std::uint8_t> proof) {
    if(failed_)reset();
    try {
      if(context.size()!=225 || trace.size()!=28+257*1024+256*8 || proof.empty() || proof.size()>2*1024*1024)
        throw std::runtime_error("invalid bounded verifier input dimensions");
      ensure_started();
      if(++sequence_==0)throw std::runtime_error("verification sequence exhausted");
      deadline_=std::chrono::steady_clock::now()+std::chrono::seconds(30);
      std::array<std::uint8_t,28> header{'N','X','V','R'};
      le(header,4,1,4);le(header,8,sequence_,8);le(header,16,context.size(),4);
      le(header,20,trace.size(),4);le(header,24,proof.size(),4);
      transfer(write_,header.data(),header.size(),true);
      transfer(write_,context.data(),context.size(),true);
      transfer(write_,trace.data(),trace.size(),true);
      transfer(write_,proof.data(),proof.size(),true);
      std::array<std::uint8_t,64> response{};
      transfer(read_,response.data(),response.size(),false);
      const auto digest=consensus::blake3_hash(proof);
      if(std::string_view(reinterpret_cast<char*>(response.data()),4)!="NXVA" || get(response,4,4)!=1 ||
         get(response,8,8)!=sequence_ || get(response,16,4)!=0 ||
         !std::equal(digest.begin(),digest.end(),response.begin()+28))
        throw std::runtime_error("official verifier response binding failed");
      const auto length=get(response,60,4),cpu=get(response,20,8);
      if(length==0 || length>2048 || cpu>30'000'000'000ULL)
        throw std::runtime_error("invalid official verifier response bounds");
      std::string summary(length,'\0');transfer(read_,summary.data(),length,false);
      if(!summary.starts_with("OFFICIAL_RUST_REAL_MODEL=PASS "))
        throw std::runtime_error("official verifier did not report full proof validation");
      return {cpu/1.0e6,std::move(summary)};
    } catch(...) {reset();failed_=true;throw;}
  }
  std::vector<std::uint8_t> render_decision(
      const consensus::Hash &request, std::span<const std::uint8_t> plaintext) {
    if (plaintext.empty() || plaintext.size() > (1U << 20))
      throw std::invalid_argument("invalid bounded decision plaintext length");
    return request_decision_plan({'N','X','K','P'}, request, plaintext, 5, (1U << 20) + (16U << 10));
  }

  std::vector<std::uint8_t> kev_manifest_plan(std::span<const std::uint8_t> manifest) {
    if (manifest.empty() || manifest.size() > (1U << 20))
      throw std::invalid_argument("invalid bounded Kev-4B manifest length");
    constexpr std::size_t layout_bytes = 800;
    return request_decision_plan({'N','X','K','M'}, manifest, {}, layout_bytes, layout_bytes);
  }

  std::vector<std::uint8_t> kev_residual(
      std::span<const std::uint8_t> manifest, std::span<const std::uint8_t> frame, bool build) {
    if (manifest.empty() || manifest.size() > (1U << 20) || frame.empty() || frame.size() > (2U << 20))
      throw std::invalid_argument("invalid bounded Kev-4B residual request");
    return request_decision_plan({'N','X','R',build ? std::uint8_t{'B'} : std::uint8_t{'P'}},
                                 manifest, frame, 5, build ? 112U << 10 : 256);
  }

  std::vector<std::uint8_t> kev_recurrent(
      std::span<const std::uint8_t> manifest, std::span<const std::uint8_t> frame, bool build) {
    if (manifest.empty() || manifest.size() > (1U << 20) || frame.empty() || frame.size() > (8U << 20))
      throw std::invalid_argument("invalid bounded Kev-4B recurrent request");
    return request_decision_plan({'N','X','Q',build ? std::uint8_t{'B'} : std::uint8_t{'P'}},
                                 manifest, frame, 5, build ? 112U << 10 : 512);
  }

  std::vector<std::uint8_t> kev_attention(
      std::span<const std::uint8_t> manifest, std::span<const std::uint8_t> frame, bool build, bool pool_continuation = false) {
    if (manifest.empty() || manifest.size() > (1U << 20) || frame.empty() || frame.size() > (8U << 20))
      throw std::invalid_argument("invalid bounded Kev-4B attention request");
    return request_decision_plan({'N','X','A',pool_continuation ? std::uint8_t{'U'} : build ? std::uint8_t{'B'} : std::uint8_t{'P'}},
                                 manifest, frame, 5, build ? 112U << 10 : 512);
  }

  std::vector<std::uint8_t> kev_pool_decision(
      std::span<const std::uint8_t> manifest, std::span<const std::uint8_t> frame) {
    if (manifest.empty() || manifest.size() > (1U << 20) || frame.empty() || frame.size() > (40U << 20))
      throw std::invalid_argument("invalid bounded Kev-4B pool decision request");
    return request_decision_plan({'N','X','K','B'}, manifest, frame, 34, (112U << 10) - 33);
  }

  enum class KevTracePhase { Captures, Weights, Build };
  std::vector<std::uint8_t> kev_trace(
      std::span<const std::uint8_t> manifest, std::span<const std::uint8_t> frame, KevTracePhase phase) {
    if (manifest.empty() || manifest.size() > (1U << 20) || frame.empty() || frame.size() > (8U << 20))
      throw std::invalid_argument("invalid bounded Kev-4B trace request");
    const auto suffix = phase == KevTracePhase::Captures ? 'P' : phase == KevTracePhase::Weights ? 'F' : 'B';
    return request_decision_plan({'N','X','T',static_cast<std::uint8_t>(suffix)}, manifest, frame, 5,
                                 phase == KevTracePhase::Build ? 4 * (112U << 10) : 1024);
  }

  void verify_signed_decision(std::span<const std::uint8_t> capture) {
    if (failed_) reset();
    try {
      if (capture.size() < 212 || capture.size() > (112U << 10) + 308)
        throw std::invalid_argument("invalid signed decision capture length");
      ensure_started();
      if (++sequence_ == 0) throw std::runtime_error("verification sequence exhausted");
      deadline_ = std::chrono::steady_clock::now() + std::chrono::seconds(30);
      std::array<std::uint8_t, 28> header{'N','X','K','S'};
      le(header, 4, 1, 4);
      le(header, 8, sequence_, 8);
      le(header, 16, capture.size(), 4);
      transfer(write_, header.data(), header.size(), true);
      transfer(write_, capture.data(), capture.size(), true);
      std::array<std::uint8_t, 52> reply{};
      transfer(read_, reply.data(), reply.size(), false);
      const auto digest = consensus::blake3_hash(capture);
      if (std::string_view(reinterpret_cast<char *>(reply.data()), 4) != "NXKV" ||
          get(reply, 4, 4) != 1 || get(reply, 8, 8) != sequence_ || get(reply, 16, 4) != 0 ||
          !std::equal(digest.begin(), digest.end(), reply.begin() + 20))
        throw std::runtime_error("official verifier did not accept the bound signed decision");
    } catch (...) {
      reset();
      failed_ = true;
      throw;
    }
  }
 private:
  std::vector<std::uint8_t> request_decision_plan(
      const std::array<std::uint8_t, 4> &kind, std::span<const std::uint8_t> context,
      std::span<const std::uint8_t> plaintext, std::size_t min_size, std::size_t max_size) {
    if (failed_) reset();
    try {
      ensure_started();
      if (++sequence_ == 0) throw std::runtime_error("verification sequence exhausted");
      deadline_ = std::chrono::steady_clock::now() + std::chrono::seconds(30);
      std::array<std::uint8_t, 28> header{};
      std::copy(kind.begin(), kind.end(), header.begin());
      le(header, 4, 1, 4);
      le(header, 8, sequence_, 8);
      le(header, 16, context.size(), 4);
      le(header, 20, plaintext.size(), 4);
      transfer(write_, header.data(), header.size(), true);
      transfer(write_, context.data(), context.size(), true);
      if (!plaintext.empty()) transfer(write_, plaintext.data(), plaintext.size(), true);
      std::array<std::uint8_t, 56> reply{};
      transfer(read_, reply.data(), reply.size(), false);
      std::vector<std::uint8_t> input(context.begin(), context.end());
      input.insert(input.end(), plaintext.begin(), plaintext.end());
      const auto digest = consensus::blake3_hash(input);
      const auto length = get(reply, 52, 4);
      if (std::string_view(reinterpret_cast<char *>(reply.data()), 4) != "NXKA" ||
          get(reply, 4, 4) != 1 || get(reply, 8, 8) != sequence_ || get(reply, 16, 4) != 0 ||
          !std::equal(digest.begin(), digest.end(), reply.begin() + 20) ||
          length < min_size || length > max_size)
        throw std::runtime_error("official verifier did not return a bound decision plan");
      std::vector<std::uint8_t> plan(length);
      transfer(read_, plan.data(), plan.size(), false);
      return plan;
    } catch (...) {
      reset();
      failed_ = true;
      throw;
    }
  }

  void ensure_started() {
#ifdef _WIN32
    if(!process_)process_=std::make_unique<platform::WindowsVerifierProcess>(std::filesystem::u8path(executable_));
#else
    if(!pid_)start();
#endif
  }
  template<class T>static void le(T &v,std::size_t p,std::uint64_t x,unsigned n){for(unsigned i=0;i<n;++i)v[p+i]=x>>(8*i);}
  template<class T>static std::uint64_t get(const T &v,std::size_t p,unsigned n){std::uint64_t x=0;for(unsigned i=0;i<n;++i)x|=std::uint64_t(v[p+i])<<(8*i);return x;}
#ifndef _WIN32
  void start() {
    int input[2],output[2];
    if(pipe2(input,O_CLOEXEC))throw std::runtime_error("verifier input pipe failed");
    if(pipe2(output,O_CLOEXEC)){close(input[0]);close(input[1]);throw std::runtime_error("verifier output pipe failed");}
    posix_spawn_file_actions_t actions;
    int rc=posix_spawn_file_actions_init(&actions);
    if(rc==0) {
      rc=posix_spawn_file_actions_adddup2(&actions,input[0],STDIN_FILENO);
      if(!rc)rc=posix_spawn_file_actions_adddup2(&actions,output[1],STDOUT_FILENO);
      char mode[]="verify-real-stream";
      std::array<char*,3> args{executable_.data(),mode,nullptr};
      if(!rc)rc=posix_spawn(&pid_,executable_.c_str(),&actions,nullptr,args.data(),environ);
      posix_spawn_file_actions_destroy(&actions);
    }
    close(input[0]);close(output[1]);
    if(rc){close(input[1]);close(output[0]);pid_=0;throw std::runtime_error("official verifier spawn failed");}
    write_=input[1];read_=output[0];
    if(fcntl(write_,F_SETFL,O_NONBLOCK)<0 || fcntl(read_,F_SETFL,O_NONBLOCK)<0)
      throw std::runtime_error("official verifier pipe setup failed");
  }
  void transfer(int fd,const void* data,std::size_t size,bool writing) {
    sigset_t mask,previous,pending;sigemptyset(&mask);sigaddset(&mask,SIGPIPE);
    if(pthread_sigmask(SIG_BLOCK,&mask,&previous))throw std::runtime_error("verifier signal mask failed");
    sigpending(&pending);bool already=sigismember(&pending,SIGPIPE);
    auto restore=[&]{if(!already){timespec zero{};sigtimedwait(&mask,nullptr,&zero);}pthread_sigmask(SIG_SETMASK,&previous,nullptr);};
    try {
      auto* bytes=static_cast<const std::uint8_t*>(data);
      while(size) {
        auto remaining=std::chrono::duration_cast<std::chrono::milliseconds>(deadline_-std::chrono::steady_clock::now()).count();
        if(remaining<=0)throw std::runtime_error("official verifier timeout");
        pollfd p{fd,static_cast<short>(writing?POLLOUT:POLLIN),0};
        auto rc=poll(&p,1,static_cast<int>(remaining));
        if(rc<0 && errno==EINTR)continue;
        if(rc<=0)throw std::runtime_error("official verifier poll failed or timed out");
        auto n=writing?::write(fd,bytes,size) : ::read(fd,const_cast<std::uint8_t*>(bytes),size);
        if(n<0 && (errno==EINTR || errno==EAGAIN))continue;
        if(n<=0)throw std::runtime_error("official verifier rejected proof or closed transport");
        bytes+=n;size-=n;
      }
      restore();
    }catch(...){restore();throw;}
  }
#else
  void transfer(int channel,const void* data,std::size_t size,bool writing) {
    (void)channel;
    process_->transfer(const_cast<void*>(data),size,writing,deadline_);
  }
#endif
  std::string executable_;
#ifdef _WIN32
  std::unique_ptr<platform::WindowsVerifierProcess> process_;
  static constexpr int read_=0,write_=1;
#else
  pid_t pid_{};int read_{-1},write_{-1};
#endif
  std::uint64_t sequence_{};bool failed_{};
  std::chrono::steady_clock::time_point deadline_;
};
}
