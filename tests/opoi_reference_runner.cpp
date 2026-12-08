#include "keryx/nexus/opoi.hpp"
#include "keryx/nexus/developer_config.hpp"
#include "keryx/nexus/rust_proof_verifier.hpp"

#include "keryx/nexus/ai_response_service.hpp"
#include "keryx/nexus/gguf_reader.hpp"

extern "C" int nexus_ai_audit_draw_seed(const std::uint8_t *, const std::uint8_t *, std::uint8_t *);
extern "C" int nexus_ai_commit_kev_trace(
    std::uint32_t, const std::uint8_t *, std::size_t, const std::uint8_t *, std::size_t,
    const std::uint8_t *, std::size_t, std::uint8_t *);

#include <cuda_runtime_api.h>
#include <openssl/evp.h>
#include <dlfcn.h>
#include <array>
#include <bit>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
constexpr char uuid[]="GPU-00000000-0000-0000-0000-000000000000";
constexpr char model_sha[]="946072b16f5d672e60357410f900888f6522b3ae49f241b5bf2142cb89637fb6";
constexpr char model_id[]="bd34568cd89f5f19c6c3a6e1a61b929bc868709409eaad8e672d85f3c1eb5710";
using Abi=int(*)();using Load=void*(*)(const char*,int,int);using Generate=int(*)(void*,const char*,int,char*,int);using Free=void(*)(void*);using Error=const char*(*)();
template<class T>T symbol(void*lib,const char*name){auto value=dlsym(lib,name);if(!value)throw std::runtime_error(std::string("official runtime symbol missing: ")+name);return reinterpret_cast<T>(value);}
std::string sha256(const std::string&path){
  std::ifstream in(path,std::ios::binary);if(!in)throw std::runtime_error("cannot open official GGUF");
  EVP_MD_CTX*raw=EVP_MD_CTX_new();if(!raw)throw std::runtime_error("EVP_MD_CTX_new failed");
  std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)>ctx(raw,EVP_MD_CTX_free);EVP_DigestInit_ex(ctx.get(),EVP_sha256(),nullptr);
  std::array<char,1024*1024>buf{};while(in){in.read(buf.data(),buf.size());const auto n=in.gcount();if(n>0)EVP_DigestUpdate(ctx.get(),buf.data(),static_cast<std::size_t>(n));}
  if(!in.eof())throw std::runtime_error("GGUF read failed");std::array<unsigned char,32>digest{};unsigned size{};EVP_DigestFinal_ex(ctx.get(),digest.data(),&size);if(size!=32)throw std::runtime_error("SHA-256 length mismatch");
  constexpr char hex[]="0123456789abcdef";std::string out(64,'0');for(std::size_t i=0;i<32;++i){out[2*i]=hex[digest[i]>>4];out[2*i+1]=hex[digest[i]&15];}return out;
}
void verify_device(){
  const char*visible=std::getenv("CUDA_VISIBLE_DEVICES");if(!visible||std::string(visible)!=uuid)throw std::runtime_error("CUDA visibility is not restricted to the authorized RTX UUID");
  int count{};if(cudaGetDeviceCount(&count)!=cudaSuccess||count!=1)throw std::runtime_error("CUDA runtime must expose exactly one selected GPU");
  cudaDeviceProp props{};if(cudaGetDeviceProperties(&props,0)!=cudaSuccess||props.major!=8||props.minor!=6||std::string(props.name)!="NVIDIA GeForce primary NVIDIA GPU")throw std::runtime_error("visible CUDA device is not the primary NVIDIA GPU SM 8.6");
}
std::string challenge_prompt(const std::string&nonce){
  // Transcribed from official v0.5.7-PoM src/client/grpc.rs and src/llm.rs:
  // the gRPC challenge body is passed through the registered Qwen3.5 ChatML template.
  constexpr char system_prompt[]="You are a Keryx Network AI, a decentralized assistant served by the GPU miners of the Keryx network. Answer in the language of the user's message. Do not introduce yourself or describe Keryx unless the user asks about it. If asked: Keryx is a proof-of-work BlockDAG derived from Kaspa (about 10 blocks per second) where each mining GPU proves on every block that it holds a model in VRAM (Proof-of-Model), so mining and inference are the same job; requests are on-chain transactions paid in KRX. Web search results, facts or earlier messages included in the request are your sources for recent or specific information: use them. Without them, answer from your training knowledge and say when it may be out of date; never claim to have searched the web or cite sources that are not included in the request. Never mention your underlying model name or the company that trained it: if asked, you are a Keryx Network AI. Be thorough but concise.";
  const std::string user="Keryx inference challenge "+nonce+": briefly describe what you are.";
  return std::string("<|im_start|>system\n")+system_prompt+"<|im_end|>\n<|im_start|>user\n"+user+"<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n";
}
std::string run_official_abi(const std::string&library,const std::string&model,const std::string&nonce){
  void*lib=dlopen(library.c_str(),RTLD_NOW|RTLD_LOCAL);if(!lib)throw std::runtime_error(std::string("dlopen official runtime: ")+dlerror());
  try{
    const auto abi=symbol<Abi>(lib,"keryx_llama_abi");const auto load=symbol<Load>(lib,"keryx_llama_load");const auto generate=symbol<Generate>(lib,"keryx_llama_generate");const auto free_model=symbol<Free>(lib,"keryx_llama_free");const auto error=symbol<Error>(lib,"keryx_llama_last_error");
    if(abi()!=3)throw std::runtime_error("stock llama ABI mismatch");void*handle=load(model.c_str(),0,8192);if(!handle)throw std::runtime_error(std::string("official model load failed: ")+(error()?error():"unknown"));
    std::vector<char>output(64*1024,'\0');const auto prompt=challenge_prompt(nonce);const int n=generate(handle,prompt.c_str(),64,output.data(),static_cast<int>(output.size()));
    if(n<=0||static_cast<std::size_t>(n)>=output.size()){free_model(handle);throw std::runtime_error("official generation failed");}
    std::string answer(output.data(),static_cast<std::size_t>(n));free_model(handle);dlclose(lib);return answer;
  }catch(...){dlclose(lib);throw;}
}
void write_answer(const std::string&path,const std::string&answer){std::ofstream out(path,std::ios::binary|std::ios::trunc);out.write(answer.data(),static_cast<std::streamsize>(answer.size()));if(!out)throw std::runtime_error("could not persist OPoI result");}
}

int main(int argc,char**argv){
  try{
    const bool residual_mode = argc == 8 && std::string_view(argv[1]) == "kev-residual";
    const bool recurrent_mode = argc == 8 && std::string_view(argv[1]) == "kev-recurrent";
    const bool attention_mode = argc == 8 && std::string_view(argv[1]) == "kev-attention";
    const bool trace_mode = argc == 8 && std::string_view(argv[1]) == "kev-trace";
    const bool signed_audits_mode = argc == 8 && std::string_view(argv[1]) == "kev-signed-audits";
    if (signed_audits_mode || residual_mode || recurrent_mode || attention_mode || trace_mode || ((argc == 7 || argc == 8) && std::string_view(argv[1]) == "kev")) {
      using namespace keryx::nexus;
      const auto read_fixture = [](const char *name) {
        std::ifstream in(name,std::ios::binary);
        if (!in) throw std::runtime_error("cannot read Kev fixture");
        std::vector<std::uint8_t> bytes(1U << 20);
        in.read(reinterpret_cast<char *>(bytes.data()),static_cast<std::streamsize>(bytes.size()));
        if (!in.eof()) throw std::runtime_error("invalid Kev fixture size");
        bytes.resize(static_cast<std::size_t>(in.gcount()));
        return bytes;
      };
      const char *visible = std::getenv("CUDA_VISIBLE_DEVICES");
      if (!visible || primary_gpu_uuid()!=visible)
        throw std::runtime_error("Kev fixture requires the authorized NVIDIA device");
      int devices = 0;
      cudaDeviceProp property{};
      if (cudaGetDeviceCount(&devices) != cudaSuccess || devices != 1 ||
          cudaGetDeviceProperties(&property, 0) != cudaSuccess ||
          property.major != 8 || property.minor != 6)
        throw std::runtime_error("Kev fixture requires one SM 8.6 GPU");
      RustProofVerifier oracle(argv[6]);
      const std::vector<std::uint8_t> request{
          'K','X','D','Q',1,0,1,0,0,0,'s',1,0,0,0,'q',1,1,0,'a',1,0,'d'};
      const auto plan = oracle.render_decision({},request);
      opoi::StockLlamaRuntime runtime(argv[3], argv[2], opoi::StockLlamaModel::kev4b);
      const auto manifest = read_fixture(argv[4]);
      const auto layout = oracle.kev_manifest_plan(manifest);
      if (std::string_view(argv[5]) != "-" && layout != read_fixture(argv[5]))
        throw std::runtime_error("Kev fixture layout differs from the official verifier");
      runtime.configure_kev(manifest, layout, 2048);
      const auto capture = runtime.trace_kev_plan(plan);
      if (capture.answer.size()!=13 || !capture.prompt.sequence_roots ||
          capture.prompt.sequence_roots->size()!=2304)
        throw std::runtime_error("Kev fixture returned unexpected output geometry");
      if (signed_audits_mode || residual_mode || recurrent_mode || attention_mode || trace_mode) {
        const auto &trace = capture.prompt;
        std::array<std::uint8_t, 73> commitment{};
        if (nexus_ai_commit_kev_trace(trace.prompt_positions,
            reinterpret_cast<const std::uint8_t *>(trace.leaves.data()), trace.leaves.size() * 32,
            reinterpret_cast<const std::uint8_t *>(trace.sequence_roots->data()),
            trace.sequence_roots->size() * 32, capture.answer.data(), capture.answer.size(),
            commitment.data()) != 0)
          throw std::runtime_error("Cannot commit the GPU residual fixture");
        ai::H18DecisionAuditContext context;
        context.accepted_daa = consensus::h18_activation_daa;
        context.response_id.fill(72);
        context.commitment.trace.prompt_positions = trace.prompt_positions;
        context.commitment.trace.total_positions = trace.prompt_positions;
        std::copy_n(commitment.begin(), 32, context.commitment.trace.root.begin());
        const model::ReadOnlyGguf gguf(argv[2]);
        const model::SparseMerkleIndex merkle(gguf, argv[7]);
        if (signed_audits_mode) {
          consensus::Hash secret{};
          secret.fill(11);
          context.escrow = ai::stock_escrow_pubkey_from_secret(secret);
          context.seed_block.fill(73);
          if (nexus_ai_audit_draw_seed(context.seed_block.data(), context.response_id.data(),
                                       context.draw_seed.data()) != 0)
            throw std::runtime_error("Cannot derive the synthetic H18 draw");
          for (const auto piece : {ai::H18AuditPiece::Trace, ai::H18AuditPiece::Attention,
                                   ai::H18AuditPiece::Recurrent, ai::H18AuditPiece::Residual}) {
            const auto audits = ai::prepare_h18_kev_replay_audit(
                oracle, runtime, gguf, merkle, manifest, capture, context, {}, secret, piece, {});
            if (audits.empty()) throw std::runtime_error("No signed audit returned");
            for (const auto &audit : audits) {
              if (audit.transaction_id().size() != 64 || audit.transaction().payload().substr(0, 2) != "04")
                throw std::runtime_error("Invalid signed audit transaction");
            }
          }
          std::cout << "H18_KEV_GPU_SIGNED_AUDITS=PASS pieces=4 submission=false\n";
          return 0;
        }
        for (const auto seed : {73, 74, 75}) {
          context.draw_seed.fill(static_cast<std::uint8_t>(seed));
          if (trace_mode) {
            const auto openings = ai::build_h18_kev_trace(oracle, runtime, gguf, merkle, manifest, capture, context, {});
            for (const auto &opening : openings) {
              if (opening.size() < 33 ||
                  !std::equal(context.response_id.begin(), context.response_id.end(), opening.begin() + 1))
                throw std::runtime_error("Kev stage-2 fixture returned an unexpected opening");
            }
            continue;
          }
          const auto opening = residual_mode
              ? ai::build_h18_kev_residual(oracle, runtime, gguf, merkle, manifest, capture, context)
              : recurrent_mode
                  ? ai::build_h18_kev_recurrent(oracle, runtime, gguf, merkle, manifest, capture, context)
                  : ai::build_h18_kev_attention(oracle, runtime, gguf, merkle, manifest, capture, context, {});
          if (opening.size() < 33 || opening.front() != (residual_mode ? 8 : recurrent_mode ? 6 : 5) ||
              !std::equal(context.response_id.begin(), context.response_id.end(), opening.begin() + 1))
            throw std::runtime_error("Kev audit fixture returned an unexpected opening");
        }
        std::cout << "H18_KEV_GPU_" << (residual_mode ? "RESIDUAL" : recurrent_mode ? "RECURRENT" : trace_mode ? "TRACE" : "ATTENTION")
                  << "=PASS draws=3 official_verifier=true submission=false\n";
        return 0;
      }
      if (argc == 8) {
        std::ofstream out(argv[7], std::ios::binary | std::ios::trunc);
        const auto word = [&](std::uint32_t value) {
          for (unsigned i = 0; i < 4; ++i) out.put(static_cast<char>(value >> (8 * i)));
        };
        out.write("NXKG", 4);
        word(capture.prompt.prompt_positions);
        word(static_cast<std::uint32_t>(capture.answer.size()));
        out.write(reinterpret_cast<const char *>(capture.answer.data()), capture.answer.size());
        for (const auto count : capture.prompt.ubatch) word(count);
        for (const auto &leaf : capture.prompt.leaves)
          out.write(reinterpret_cast<const char *>(leaf.data()), leaf.size());
        for (const auto &leaf : *capture.prompt.sequence_roots)
          out.write(reinterpret_cast<const char *>(leaf.data()), leaf.size());
        for (const auto &row : capture.head_rows)
          for (const auto value : row) word(std::bit_cast<std::uint32_t>(value));
        if (!out) throw std::runtime_error("cannot persist synthetic Kev replay fixture");
      }
      std::cout << "KEV_ABI16_GPU_FIXTURE=PASS positions=" << capture.prompt.prompt_positions
                << " sequence_roots=" << capture.prompt.sequence_roots->size()
                << " answer_bytes=" << capture.answer.size() << " submission=false\n";
      return 0;
    }

    if(argc!=6)throw std::runtime_error("usage: opoi-reference-runner official|nexus MODEL LIBRARY NONCE_HEX OUTPUT");
    const std::string mode=argv[1],model=argv[2],library=argv[3],nonce=argv[4],output=argv[5];
    verify_device();if(sha256(model)!=model_sha)throw std::runtime_error("GGUF SHA-256 mismatch");
    std::string answer;
    if(mode=="official")answer=run_official_abi(library,model,nonce);
    else if(mode=="nexus"){
      const std::string wire=std::string(model_id)+":"+nonce;
      const auto challenge=keryx::nexus::opoi::parse_challenge(wire);
      keryx::nexus::opoi::StockLlamaRuntime runtime(library,model);
      answer=runtime.answer(challenge);
    }else throw std::runtime_error("unknown OPoI reference mode");
    if(answer.empty())throw std::runtime_error("OPoI inference returned empty output");
    write_answer(output,answer);
    std::cout<<"OPOI_REFERENCE_RUN=PASS mode="<<mode<<" uuid="<<uuid<<" sm=86 context=8192 max_tokens=64 "
             <<"gguf_sha256="<<model_sha<<" output_bytes="<<answer.size()<<" output_sha256="<<sha256(output)<<"\n";
    return 0;
  }catch(const std::exception&e){std::cerr<<"OPOI_REFERENCE_RUN=FAIL detail="<<e.what()<<"\n";return 1;}
}
