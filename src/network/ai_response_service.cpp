#include "keryx/nexus/replay_boundary.hpp"
#include "keryx/nexus/h15_bridge.h"
#include "keryx/nexus/protocol_rules.hpp"
#include "keryx/nexus/platform/io.hpp"
#include "keryx/nexus/ai_response_service.hpp"
#include "keryx/nexus/trace_capture.hpp"
#include "keryx/nexus/gguf_reader.hpp"
#include "keryx/nexus/opoi.hpp"
#include "keryx/nexus/rust_proof_verifier.hpp"
#include "keryx/nexus/submission_ledger.hpp"
#include <chrono>
#include <utility>

#include "messages.grpc.pb.h"

#include <curl/curl.h>
#include <openssl/sha.h>
#include <grpcpp/grpcpp.h>

#include <algorithm>
#include <bit>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <zlib.h>

extern "C" {
int nexus_ai_open_request_v2(const std::uint8_t *, std::size_t, const std::uint8_t *,
                          std::uint8_t *, std::size_t *, std::uint8_t *);
int nexus_ai_seal_private_response_v2(const std::uint8_t *, std::size_t, const std::uint8_t *, const std::uint8_t *,
                                  const std::uint8_t *, std::size_t, std::uint8_t *, std::size_t *);
int nexus_ai_build_signed_response(const std::uint8_t *, const std::uint8_t *, const std::uint8_t *,
                                   std::uint64_t, const std::uint8_t *, std::size_t,
                                   const std::uint8_t *, std::size_t, std::uint8_t *, std::size_t *);
int nexus_ai_build_signed_native_response(const std::uint8_t*,const std::uint8_t*,const std::uint8_t*,std::uint64_t,
 const std::uint8_t*,std::size_t,const std::uint8_t*,std::size_t,std::uint8_t*,std::size_t*,const std::uint8_t*,std::size_t,std::uint32_t);
int nexus_ai_commit_kev_trace(std::uint32_t, const std::uint8_t *, std::size_t,
                             const std::uint8_t *, std::size_t, const std::uint8_t *,
                             std::size_t, std::uint8_t *);
int nexus_ai_kev_replay_record(const std::uint8_t *, std::size_t, const std::uint8_t *,
                              const std::uint8_t *, std::size_t, std::uint8_t *, NexusH15Buffer *);
int nexus_ai_audit_draw_seed(const std::uint8_t *, const std::uint8_t *, std::uint8_t *);
int nexus_ai_sign_kev_piece(
    const std::uint8_t *, const std::uint8_t *, const std::uint8_t *, const std::uint8_t *,
    const std::uint8_t *, std::size_t, std::uint8_t *, std::size_t *, std::uint8_t);
int nexus_ai_sign_kev_opening(
    const std::uint8_t *, const std::uint8_t *, const std::uint8_t *, const std::uint8_t *,
    const std::uint8_t *, std::size_t, std::uint8_t *, std::size_t *);
int nexus_ai_kev_replay_roots(std::uint32_t, const std::uint8_t *, std::size_t,
                             const std::uint8_t *, std::size_t, std::uint8_t *, std::size_t);
int nexus_ai_wrap_kev_answer(const std::uint8_t *, std::size_t, const std::uint8_t *,
                             std::size_t, std::uint8_t *, std::size_t *);
int nexus_ai_verify_response_v2(const std::uint8_t *, std::size_t, const std::uint8_t *,
                             const std::uint8_t *, const std::uint8_t *, std::size_t, std::uint8_t *, std::size_t *);
int nexus_ai_verify_built_response(const std::uint8_t *, std::size_t, const std::uint8_t *,
                                    const std::uint8_t *, const std::uint8_t *, std::size_t);
int nexus_ai_verify_escrow_delegation(const std::uint8_t *, std::size_t,
                                     const std::uint8_t *, const std::uint8_t *);
std::uint64_t nexus_ai_max_answer_len(std::uint32_t);
int nexus_ai_response_request_hash(const std::uint8_t *, std::size_t, std::uint8_t *);
int nexus_ai_escrow_pubkey_from_secret(const std::uint8_t *, std::uint8_t *);
}

namespace keryx::nexus::ai {
namespace {
std::string sha256_hex(std::string_view value) {
  std::array<unsigned char, SHA256_DIGEST_LENGTH> digest{};
  SHA256(reinterpret_cast<const unsigned char *>(value.data()), value.size(), digest.data());
  static constexpr char hex[] = "0123456789abcdef";
  std::string out(64, '0');
  for (std::size_t i = 0; i < digest.size(); ++i) {
    out[i * 2] = hex[digest[i] >> 4]; out[i * 2 + 1] = hex[digest[i] & 15U];
  }
  return out;
}

std::optional<std::vector<std::uint8_t>> decode_hex(std::string_view in) {
  if ((in.size() & 1U) != 0) return std::nullopt;
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::vector<std::uint8_t> out(in.size() / 2);
  for (std::size_t i = 0; i < out.size(); ++i) {
    const int hi = nibble(in[i * 2]), lo = nibble(in[i * 2 + 1]);
    if (hi < 0 || lo < 0) return std::nullopt;
    out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
  }
  return out;
}

std::string encode_hex(std::span<const std::uint8_t> in) {
  static constexpr char digits[] = "0123456789abcdef";
  std::string out(in.size() * 2, '0');
  for (std::size_t i = 0; i < in.size(); ++i) {
    out[i * 2] = digits[in[i] >> 4]; out[i * 2 + 1] = digits[in[i] & 15U];
  }
  return out;
}

std::string state_field(const ResponseJournalRecord &record) {
  return record.request_id + "|" + record.transaction_id + "|" + response_state_name(record.state);
}

std::optional<ResponseState> parse_state(std::string_view value) {
  for (int i = static_cast<int>(ResponseState::Discovered);
       i <= static_cast<int>(ResponseState::RequestClosed); ++i) {
    const auto candidate = static_cast<ResponseState>(i);
    if (value == response_state_name(candidate)) return candidate;
  }
  return std::nullopt;
}

bool terminal(ResponseState state) {
  return state == ResponseState::RpcAcknowledged || state == ResponseState::RpcRejected ||
         state == ResponseState::Finalized || state == ResponseState::Expired ||
         state == ResponseState::Failed || state == ResponseState::NotAssigned || state == ResponseState::RequestClosed;
}

bool allowed_transition(ResponseState from, ResponseState to) {
  if (to == ResponseState::Failed || to == ResponseState::Expired || to == ResponseState::RequestClosed) return !terminal(from);
  switch (from) {
    case ResponseState::Discovered: return to == ResponseState::Assigned || to == ResponseState::NotAssigned;
    case ResponseState::Assigned: return to == ResponseState::RequestValidated;
    case ResponseState::RequestValidated: return to == ResponseState::Inferencing;
    case ResponseState::Inferencing: return to == ResponseState::ResponsePrepared;
    case ResponseState::ResponsePrepared: return to == ResponseState::ResponseSigned || to == ResponseState::ResponsePublished;
    case ResponseState::ResponseSigned: return to == ResponseState::ResponsePublished || to == ResponseState::TransactionPrepared;
    case ResponseState::ResponsePublished: return to == ResponseState::ResponseSigned || to == ResponseState::TransactionPrepared;
    case ResponseState::TransactionPrepared: return to == ResponseState::Submitting;
    case ResponseState::Submitting: return to == ResponseState::RpcAcknowledged || to == ResponseState::RpcRejected || to == ResponseState::UnknownAfterTimeout || to == ResponseState::ChainObserved;
    case ResponseState::UnknownAfterTimeout: return to == ResponseState::RpcAcknowledged || to == ResponseState::RpcRejected || to == ResponseState::ChainObserved;
    case ResponseState::RpcAcknowledged: return to == ResponseState::ChainObserved || to == ResponseState::Finalized;
    case ResponseState::ChainObserved: return to == ResponseState::Finalized || to == ResponseState::ResponseReorged;
    case ResponseState::ResponseReorged: return to == ResponseState::ChainObserved;
    case ResponseState::RequestClosed: return to == ResponseState::ChainObserved;
    case ResponseState::RpcRejected: case ResponseState::Finalized: case ResponseState::Expired:
    case ResponseState::Failed: case ResponseState::NotAssigned: return false;
  }
  return false;
}

void append_le(std::string &out, std::uint64_t n, unsigned width) {
  for (unsigned i = 0; i < width; ++i) out.push_back(static_cast<char>(n >> (i * 8U)));
}

std::string official_txid(const protowire::RpcTransaction &tx) {
  const auto id = consensus_transaction_id(tx);
  if (!id) throw std::runtime_error("AiResponse transaction ID calculation failed");
  return encode_hex(*id);
}

std::string prompt_from_private(std::span<const std::uint8_t> input) {
  static constexpr std::array<std::uint8_t, 4> magic{0x00, 'K', 'Z', 0x01};
  if (input.size() < magic.size() || !std::equal(magic.begin(), magic.end(), input.begin()))
    return std::string(reinterpret_cast<const char *>(input.data()), input.size());
  // Raw DEFLATE with max cap of 1 MiB. A stream that fails to inflate yields partial output or raw bytes.
  z_stream stream{};
  stream.next_in = const_cast<Bytef *>(reinterpret_cast<const Bytef *>(input.data() + magic.size()));
  stream.avail_in = static_cast<uInt>(input.size() - magic.size());
  if (inflateInit2(&stream, -MAX_WBITS) != Z_OK) {
    return std::string(reinterpret_cast<const char *>(input.data() + magic.size()), input.size() - magic.size());
  }
  std::string output;
  std::array<char, 16384> chunk{};
  constexpr std::size_t max_len = 1U << 20;
  int rc = Z_OK;
  while (rc == Z_OK && output.size() < max_len) {
    stream.next_out = reinterpret_cast<Bytef *>(chunk.data());
    const auto space = std::min<std::size_t>(chunk.size(), max_len - output.size());
    stream.avail_out = static_cast<uInt>(space);
    rc = inflate(&stream, Z_NO_FLUSH);
    const auto produced = space - stream.avail_out;
    output.append(chunk.data(), produced);
  }
  inflateEnd(&stream);
  if (output.empty()) {
    return std::string(reinterpret_cast<const char *>(input.data() + magic.size()), input.size() - magic.size());
  }
  return output;
}

std::array<std::uint8_t, 34> sha256_multihash(std::span<const std::uint8_t> bytes) {
  std::array<std::uint8_t, 34> cid{};
  cid[0] = 0x12; cid[1] = 0x20;
  SHA256(bytes.data(), bytes.size(), cid.data() + 2);
  return cid;
}

struct CurlBuffer { std::string bytes; std::size_t limit{4*1024*1024}; };
size_t curl_write(char *data, size_t size, size_t count, void *user) {
  auto &buffer=*static_cast<CurlBuffer *>(user);
  if(size && count>std::numeric_limits<std::size_t>::max()/size)return 0;
  const auto n = size * count;
  if(n>buffer.limit-buffer.bytes.size())return 0;
  try {buffer.bytes.append(data,n);} catch (...) {return 0;}
  return n;
}

std::pair<std::string, bool> endpoint_target(std::string_view endpoint) {
  bool tls = false;
  std::string target;
  if (endpoint.starts_with("grpcs://")) { tls = true; target = endpoint.substr(8); }
  else if (endpoint.starts_with("grpc://")) target = endpoint.substr(7);
  else throw std::invalid_argument("AI response RPC endpoint requires grpc:// loopback or grpcs:// TLS");
  if (!tls) {
    const auto colon = target.rfind(':');
    if (colon == std::string::npos) throw std::invalid_argument("AI response endpoint has no port");
    const auto host = target.substr(0, colon);
    in_addr addr{};
    if (inet_pton(AF_INET, host.c_str(), &addr) != 1 || (ntohl(addr.s_addr) >> 24U) != 127U)
      throw std::invalid_argument("plaintext AI response transport is restricted to numeric IPv4 loopback");
  }
  return {target, tls};
}
}

const char *response_state_name(ResponseState state) noexcept {
  switch (state) {
    case ResponseState::Discovered: return "DISCOVERED"; case ResponseState::Assigned: return "ASSIGNED";
    case ResponseState::RequestValidated: return "REQUEST_VALIDATED"; case ResponseState::Inferencing: return "INFERENCING";
    case ResponseState::ResponsePrepared: return "RESPONSE_PREPARED"; case ResponseState::ResponseSigned: return "RESPONSE_SIGNED";
    case ResponseState::ResponsePublished: return "RESPONSE_PUBLISHED"; case ResponseState::TransactionPrepared: return "TRANSACTION_PREPARED";
    case ResponseState::Submitting: return "SUBMITTING"; case ResponseState::RpcAcknowledged: return "RPC_ACKNOWLEDGED";
    case ResponseState::RpcRejected: return "RPC_REJECTED"; case ResponseState::UnknownAfterTimeout: return "UNKNOWN_AFTER_TIMEOUT";
    case ResponseState::ChainObserved: return "CHAIN_OBSERVED"; case ResponseState::Finalized: return "FINALIZED";
    case ResponseState::Expired: return "EXPIRED"; case ResponseState::Failed: return "FAILED"; case ResponseState::NotAssigned: return "NOT_ASSIGNED";
    case ResponseState::ResponseReorged: return "RESPONSE_REORGED";
    case ResponseState::RequestClosed: return "REQUEST_CLOSED";
  }
  return "UNKNOWN";
}

ResponseJournal::ResponseJournal(std::filesystem::path path) : path_(std::filesystem::absolute(std::move(path)).lexically_normal()) {
  const auto text = path_.string();
  if (text == "/tmp" || text.starts_with("/tmp/")) throw std::invalid_argument("response journal must not use /tmp");
}

void ResponseJournal::recover() {
  std::lock_guard lock(mutex_);
  std::ifstream in(path_);
  if (!in) {
    std::error_code error;
    const auto status = std::filesystem::symlink_status(path_, error);
    if ((error && error != std::errc::no_such_file_or_directory) ||
        status.type() != std::filesystem::file_type::not_found)
      throw std::runtime_error("cannot open existing AiResponse journal; recovery refused");
    records_.clear(); // A genuinely absent journal retains the fresh-start behavior.
    return;
  }
  // Publish only a completely validated reconstruction. A corrupt tail or read
  // error must not replace an ambiguous receipt with an earlier prefix state.
  decltype(records_) recovered;
  std::string line;
  while (std::getline(in, line)) {
    const auto last = line.rfind('|');
    if (last == std::string::npos || sha256_hex(std::string_view(line).substr(0, last)) != line.substr(last + 1))
      throw std::runtime_error("AiResponse journal checksum mismatch; refusing recovery");
    const auto first = line.find('|');
    const auto second = line.find('|', first + 1);
    if (first == std::string::npos || second == std::string::npos) throw std::runtime_error("AiResponse journal record malformed");
    const auto state = parse_state(std::string_view(line).substr(second + 1, last - second - 1));
    if (!state || first != 64 || (second - first - 1 != 0 && second - first - 1 != 64))
      throw std::runtime_error("AiResponse journal record fields invalid");
    ResponseJournalRecord record{line.substr(0, first), line.substr(first + 1, second - first - 1), *state};
    if (record.request_id.find_first_not_of("0123456789abcdef") != std::string::npos ||
        (!record.transaction_id.empty() && record.transaction_id.find_first_not_of("0123456789abcdef") != std::string::npos))
      throw std::runtime_error("AiResponse journal identifiers malformed");
    recovered[record.request_id] = std::move(record);
  }
  if (!in.eof() || in.bad())
    throw std::runtime_error("AiResponse journal read failed; recovery refused");
  records_.swap(recovered);
}

bool ResponseJournal::begin(std::string id) {
  if (id.size() != 64 || id.find_first_not_of("0123456789abcdef") != std::string::npos)
    throw std::invalid_argument("AiResponse journal request ID must be lowercase hex");
  std::lock_guard lock(mutex_);
  if (records_.contains(id)) return false;
  ResponseJournalRecord record{std::move(id), {}, ResponseState::Discovered};
  append_locked(record);
  records_.emplace(record.request_id, record);
  return true;
}

bool ResponseJournal::reconsider_unsubmitted_not_assigned(std::string_view id) {
  std::lock_guard lock(mutex_);auto it=find_record(records_, id);
  if(it==records_.end()||it->second.state!=ResponseState::NotAssigned||!it->second.transaction_id.empty())return false;
  ResponseJournalRecord reset{std::string(id),{},ResponseState::Discovered};
  append_locked(reset);it->second=std::move(reset);return true;
}

bool ResponseJournal::reset_pre_submission(std::string_view id) {
  std::lock_guard lock(mutex_);
  auto it = find_record(records_, id);
  if (it == records_.end() || terminal(it->second.state) ||
      it->second.state == ResponseState::Submitting ||
      it->second.state == ResponseState::UnknownAfterTimeout ||
      it->second.state == ResponseState::RpcAcknowledged ||
      it->second.state == ResponseState::RpcRejected ||
      it->second.state == ResponseState::ChainObserved ||
      it->second.state == ResponseState::Finalized) return false;
  ResponseJournalRecord reset{std::string(id), {}, ResponseState::Discovered};
  append_locked(reset);
  it->second = std::move(reset);
  return true;
}

bool ResponseJournal::recover_persisted_response(std::string_view id,std::string_view txid) {
 std::lock_guard lock(mutex_);auto it=find_record(records_, id);
 if(it==records_.end()||terminal(it->second.state)||it->second.state==ResponseState::ChainObserved)return false;
 if(txid.size()!=64||txid.find_first_not_of("0123456789abcdef")!=std::string_view::npos||(!it->second.transaction_id.empty()&&it->second.transaction_id!=txid))throw std::runtime_error("H15 persisted response/journal identity conflict");
 if(it->second.state==ResponseState::UnknownAfterTimeout&&it->second.transaction_id==txid)return true;
 auto recovered=it->second;recovered.transaction_id=txid;recovered.state=ResponseState::UnknownAfterTimeout;
 append_locked(recovered);it->second=std::move(recovered);return true;
}

bool ResponseJournal::transition(std::string_view id, ResponseState next, std::string txid) {
  std::lock_guard lock(mutex_);
  auto it = find_record(records_, id);
  if (it == records_.end() || !allowed_transition(it->second.state, next)) return false;
  if (!txid.empty() && (txid.size() != 64 || txid.find_first_not_of("0123456789abcdef") != std::string::npos))
    throw std::invalid_argument("AiResponse journal transaction ID must be lowercase hex");
  if (!txid.empty() && !it->second.transaction_id.empty() && txid != it->second.transaction_id)
    throw std::invalid_argument("AiResponse journal transaction identity conflict");
  auto updated = it->second;
  if (!txid.empty()) updated.transaction_id = std::move(txid);
  updated.state = next;
  append_locked(updated);
  it->second = std::move(updated);
  return true;
}

bool ResponseJournal::mark_response_reorged(std::string_view id) {
  return transition(id, ResponseState::ResponseReorged);
}

std::optional<ResponseJournalRecord> ResponseJournal::get(std::string_view id) const {
  std::lock_guard lock(mutex_); const auto it = find_record(records_, id);
  if (it == records_.end()) return std::nullopt;
  return it->second;
}

std::vector<ResponseJournalRecord> ResponseJournal::unresolved() const {
  std::lock_guard lock(mutex_); std::vector<ResponseJournalRecord> out;
  for (const auto &[_, record] : records_) if (!terminal(record.state)) out.push_back(record);
  return out;
}

std::vector<ResponseJournalRecord> ResponseJournal::snapshot() const {
  std::lock_guard lock(mutex_);
  std::vector<ResponseJournalRecord> out;
  out.reserve(records_.size());
  for (const auto &[_, record] : records_) out.push_back(record);
  std::sort(out.begin(), out.end(), [](const auto &a, const auto &b) {
    return a.request_id < b.request_id;
  });
  return out;
}

void ResponseJournal::append_locked(const ResponseJournalRecord &record) {
  std::filesystem::create_directories(path_.parent_path());
  const auto body = state_field(record);
  const auto line = body + "|" + sha256_hex(body) + "\n";
  const int fd = keryx::nexus::platform::io::open(path_.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
  if (fd < 0) throw std::runtime_error("cannot open AiResponse journal");
  std::size_t offset = 0;
  while (offset < line.size()) {
    const auto n = keryx::nexus::platform::io::write(fd, line.data() + offset, line.size() - offset);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) { keryx::nexus::platform::io::close(fd); throw std::runtime_error("AiResponse journal write failed"); }
    offset += static_cast<std::size_t>(n);
  }
  if (keryx::nexus::platform::io::fsync(fd) != 0) { keryx::nexus::platform::io::close(fd); throw std::runtime_error("AiResponse journal fsync failed"); }
  keryx::nexus::platform::io::close(fd);
}

int stock_open_request(std::span<const std::uint8_t> payload, const std::array<std::uint8_t, 32> &secret,
                       std::vector<std::uint8_t> &prompt, bool &is_private) {
  std::size_t length = 0; std::uint8_t private_flag = 0;
  int rc = nexus_ai_open_request_v2(payload.data(), payload.size(), secret.data(), nullptr, &length, &private_flag);
  if (rc != 2 && rc != 0) return rc;
  prompt.resize(length); is_private = private_flag != 0;
  rc = nexus_ai_open_request_v2(payload.data(), payload.size(), secret.data(), prompt.data(), &length, &private_flag);
  if (rc == 0) prompt.resize(length); else prompt.clear();
  return rc;
}

std::optional<std::uint32_t> stock_request_prompt_size(const protowire::RpcTransaction &tx,const std::array<std::uint8_t,32> &secret) {
 try {const auto payload=decode_hex(tx.payload());if(!payload||payload->size()>2U*1024*1024)return std::nullopt;
  std::vector<std::uint8_t> bytes;bool priv=false;if(stock_open_request(*payload,secret,bytes,priv)!=0)return std::nullopt;
  const auto length=priv?prompt_from_private(bytes).size():bytes.size();if(length>1U<<20)return std::nullopt;return static_cast<std::uint32_t>(length);
 }catch(...){return std::nullopt;}
}

std::vector<std::uint8_t> stock_seal_private_response(std::span<const std::uint8_t> request_payload,
    const std::array<std::uint8_t, 32> &request, const std::array<std::uint8_t, 32> &secret,
    std::span<const std::uint8_t> answer) {
  std::size_t length = 0;
  int rc = nexus_ai_seal_private_response_v2(request_payload.data(), request_payload.size(), request.data(), secret.data(), answer.data(), answer.size(), nullptr, &length);
  if (rc != 2 && rc != 0) throw std::runtime_error("official private response sealing failed");
  std::vector<std::uint8_t> out(length);
  rc = nexus_ai_seal_private_response_v2(request_payload.data(), request_payload.size(), request.data(), secret.data(), answer.data(), answer.size(), out.data(), &length);
  if (rc != 0) throw std::runtime_error("official private response sealing failed");
  out.resize(length); return out;
}

std::vector<std::uint8_t> stock_build_signed_response(const std::array<std::uint8_t, 32> &request,
    const std::array<std::uint8_t, 32> &secret, const std::array<std::uint8_t, 34> &cid,
    std::uint64_t daa, std::span<const std::uint8_t> answer, std::span<const std::uint8_t> body) {
  std::size_t length = 0;
  int rc = nexus_ai_build_signed_response(request.data(), secret.data(), cid.data(), daa,
      answer.data(), answer.size(), body.data(), body.size(), nullptr, &length);
  if (rc != 2 && rc != 0) throw std::runtime_error("official AiResponse payload builder failed");
  std::vector<std::uint8_t> out(length);
  rc = nexus_ai_build_signed_response(request.data(), secret.data(), cid.data(), daa,
      answer.data(), answer.size(), body.data(), body.size(), out.data(), &length);
  if (rc != 0) throw std::runtime_error("official AiResponse payload serialization failed");
  out.resize(length); return out;
}

bool stock_verify_response(std::span<const std::uint8_t> payload, const std::array<std::uint8_t, 32> &request,
    const std::array<std::uint8_t, 32> &pubkey, const std::optional<std::vector<std::uint8_t>> &requester_secret,
    std::vector<std::uint8_t> *answer) {
  std::size_t length = answer ? answer->size() : 0;
  const int rc = nexus_ai_verify_response_v2(payload.data(), payload.size(), request.data(), pubkey.data(),
      requester_secret ? requester_secret->data() : nullptr, requester_secret ? requester_secret->size() : 0, answer && !answer->empty() ? answer->data() : nullptr, &length);
  if (rc == 2 && answer) {
    answer->resize(length);
    const int retry = nexus_ai_verify_response_v2(payload.data(), payload.size(), request.data(), pubkey.data(),
        requester_secret ? requester_secret->data() : nullptr, requester_secret ? requester_secret->size() : 0, answer->data(), &length);
    if (retry != 0) return false;
    answer->resize(length); return true;
  }
  if (rc == 0 && answer) answer->resize(length);
  return rc == 0;
}

bool stock_verify_built_response(std::span<const std::uint8_t> payload,
    const std::array<std::uint8_t, 32> &request, const std::array<std::uint8_t, 32> &pubkey,
    std::span<const std::uint8_t> sealed_body) {
  return nexus_ai_verify_built_response(payload.data(), payload.size(), request.data(),
      pubkey.data(), sealed_body.data(), sealed_body.size()) == 0;
}

bool stock_verify_response_signature(std::span<const std::uint8_t> payload,
    const std::array<std::uint8_t, 32> &request, const std::array<std::uint8_t, 32> &pubkey) {
  std::size_t unused = 0;
  const int rc = nexus_ai_verify_response_v2(payload.data(), payload.size(), request.data(),
      pubkey.data(), nullptr, 0, nullptr, &unused);
  // The pinned Rust bridge returns -8 only AFTER request/responder binding and
  // Schnorr authentication succeed, when a private answer has no requester secret.
  // Full verification/decryption above retains its original stricter contract.
  constexpr int authenticated_private_answer_without_secret = -8;
  return rc == 0 || rc == authenticated_private_answer_without_secret;
}

AiResponseService::AiResponseService(AiResponseConfig config)
    : config_(std::move(config)), journal_(config_.journal_path) {}
void AiResponseService::recover() { journal_.recover(); }
bool AiResponseService::discover(const protowire::RpcTransaction &transaction,
                                 std::uint64_t containing_daa,
                                 const std::vector<ServiceProvider> *providers,
                                 std::optional<std::uint64_t> current_daa) {
  const auto request=parse_request(transaction,containing_daa,nullptr,config_.network);
  if (!request) return false;
  const auto id = request->stable_id;

  const bool model_mismatch = !config_.model_id.empty() && request->model_id != config_.model_id;
  if (model_mismatch) {
    (void)journal_.begin(id);
    (void)journal_.transition(id, ResponseState::NotAssigned);
    return false;
  }

  const bool is_new = journal_.begin(id);
  const auto old = journal_.get(id);
  if (!is_new && old && terminal(old->state)) return false;
  const auto deadline = service_response_deadline(
      containing_daa, config_.tier, request->max_tokens,
      containing_daa >= mainnet_signed_response_activation_daa)
      .value_or(containing_daa + stock_response_window_daa);

  bool first_observation=false;
  {
    std::lock_guard lock(discovered_mutex_);
    first_observation=!discovered_requests_.contains(id);
    discovered_requests_[id] = DiscoveredRequestInfo{
        id, containing_daa, request->model_id, request->is_private,
        request->prompt_or_private_envelope, request->max_tokens, deadline};
  }

  if (providers != nullptr) {
    const auto escrow_hex = hex_encode(config_.escrow_pubkey.data(), config_.escrow_pubkey.size());
    const auto assignment = classify_assignment(*request, config_.service_identity,
                                                escrow_hex, config_.tier, *providers);
    if (assignment == Assignment::NotAssigned) {
      (void)journal_.transition(id, ResponseState::NotAssigned);
      return false;
    }
    if (assignment == Assignment::Invalid) {
      (void)journal_.transition(id, ResponseState::Failed);
      return false;
    }
    const auto now_daa = current_daa.value_or(containing_daa);
    if (now_daa > deadline) {
      (void)journal_.transition(id, ResponseState::Expired);
      return false;
    }
    (void)journal_.transition(id, ResponseState::Assigned);
    return first_observation;
  }
  return first_observation;
}

ReconciliationResult AiResponseService::reconcile_discovered(
    const std::vector<ServiceProvider> &providers,
    std::uint64_t current_daa,
    bool providers_available,
    const std::function<bool(std::string_view request_id)> &has_audit_obligation) {
  ReconciliationResult result{};
  const auto unresolved = journal_.unresolved();
  const auto escrow_hex = hex_encode(config_.escrow_pubkey.data(), config_.escrow_pubkey.size());
  const auto model_hex = hex_encode(config_.model_id.data(), config_.model_id.size());

  const auto id_equal = [](std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i)
      if (std::tolower(static_cast<unsigned char>(a[i])) !=
          std::tolower(static_cast<unsigned char>(b[i]))) return false;
    return true;
  };

  const bool is_provider_listed = providers_available && std::any_of(
      providers.begin(), providers.end(), [&](const auto &p) {
        return p.tier == config_.tier && id_equal(p.model_id, model_hex) &&
               id_equal(p.identity, config_.service_identity) &&
               id_equal(p.escrow_pubkey, escrow_hex);
      });

  for (const auto &record : unresolved) {
    if (record.state != ResponseState::Discovered) continue;
    const auto &id = record.request_id;

    std::optional<DiscoveredRequestInfo> info;
    {
      std::lock_guard lock(discovered_mutex_);
      auto it = discovered_requests_.find(id);
      if (it != discovered_requests_.end()) info = it->second;
    }

    if (info) {
      if (!config_.model_id.empty() && info->model_id != config_.model_id) {
        if (journal_.transition(id, ResponseState::NotAssigned)) {
          result.unassigned_count++;
          result.reconciled_count++;
        }
        continue;
      }
      if (current_daa > info->deadline) {
        if (journal_.transition(id, ResponseState::Expired)) {
          result.expired_count++;
          result.reconciled_count++;
        }
        continue;
      }
      if (!providers_available) {
        result.unresolved_blockers++;
        continue;
      }
      Request req;
      req.stable_id = id;
      req.model_id = info->model_id;
      req.max_tokens = info->max_tokens;
      req.is_private = info->is_private;
      req.prompt_or_private_envelope = info->envelope;
      const auto assignment = classify_assignment(req, config_.service_identity,
                                                  escrow_hex, config_.tier, providers);
      if (assignment == Assignment::NotAssigned) {
        if (journal_.transition(id, ResponseState::NotAssigned)) {
          result.unassigned_count++;
          result.reconciled_count++;
        }
      } else if (assignment == Assignment::Invalid) {
        if (journal_.transition(id, ResponseState::Failed)) {
          result.reconciled_count++;
        }
      } else {
        (void)journal_.transition(id, ResponseState::Assigned);
        result.assigned_obligations++;
        result.unresolved_blockers++;
      }
    } else {
      if (!providers_available) {
        result.unresolved_blockers++;
        continue;
      }
      const bool audit_active = has_audit_obligation && has_audit_obligation(id);
      if (audit_active) {
        (void)journal_.transition(id, ResponseState::Assigned);
        result.assigned_obligations++;
        result.unresolved_blockers++;
        continue;
      }
      if (!is_provider_listed) {
        if (journal_.transition(id, ResponseState::NotAssigned)) {
          result.unassigned_count++;
          result.reconciled_count++;
        }
      } else {
        result.unresolved_blockers++;
      }
    }
  }
  return result;
}

std::size_t AiResponseService::reconcile_ambiguous(
    const std::function<bool(std::string_view txid)> &known,
    const std::function<AiRequestAdmission(std::string_view)> &admission) {
  if (!known) return 0;
  std::size_t reconciled = 0;
  for (const auto &record : journal_.unresolved()) {
    if ((record.state == ResponseState::Submitting ||
         record.state == ResponseState::UnknownAfterTimeout) &&
        !record.transaction_id.empty()) {
      bool is_known = false;
      try { is_known = known(record.transaction_id); } catch (...) { is_known = false; }
      if (is_known && journal_.transition(record.request_id, ResponseState::RpcAcknowledged)) {
        ++reconciled;
      } else if(!is_known && admission) {
        // Canonical closure ends the duty, not the historical unknown delivery.
        // Keep its txid and every prior journal entry; never fabricate an ACK.
        try {
          const auto status=admission(record.request_id);
          if(status.state==AiRequestAdmission::State::Closed &&
              journal_.transition(record.request_id,ResponseState::RequestClosed))++reconciled;
        } catch(...) { /* unavailable evidence cannot clear recovery */ }
      }
    }
  }
  return reconciled;
}

std::optional<DiscoveredRequestInfo> AiResponseService::get_discovered_info(std::string_view request_id) const {
  std::lock_guard lock(discovered_mutex_);
  auto it = discovered_requests_.find(std::string(request_id));
  if (it == discovered_requests_.end()) return std::nullopt;
  return it->second;
}
std::size_t AiResponseService::observe_block(const protowire::RpcBlock &block) {
  constexpr std::string_view response_subnetwork="0400000000000000000000000000000000000000";
  std::size_t observed=0;
  for(const auto &tx:block.transactions()) {
    if(tx.subnetworkid()!=response_subnetwork)continue;
    const auto payload=decode_hex(tx.payload());if(!payload)continue;
    const auto request_hash=stock_response_request_hash(*payload);if(!request_hash)continue;
    const auto trace=stock_response_trace(*payload);
    const auto id=hex_encode(request_hash->data(),request_hash->size());
    const auto record=journal_.get(id);if(!record)continue;
    if(record->state!=ResponseState::RpcAcknowledged&&record->state!=ResponseState::Submitting&&
       record->state!=ResponseState::UnknownAfterTimeout&&record->state!=ResponseState::ChainObserved&&
       record->state!=ResponseState::ResponseReorged)continue;
    if(!stock_verify_response_signature(*payload,*request_hash,config_.escrow_pubkey))continue;
    if(trace)std::cout<<"AI_RESPONSE_TRACE_OBSERVED request="<<id<<" stage="<<unsigned(trace->stage)
                     <<" positions="<<trace->total_positions<<" correctness=OPENING_REQUIRED\n"<<std::flush;
    if(block.has_verbosedata()&&!block.verbosedata().hash().empty()) {
      const auto block_hash=block.verbosedata().hash();
      std::lock_guard lock(observed_mutex_);
      response_blocks_[id].insert(block_hash);
      blocks_by_response_[block_hash].insert(id);
    }
    if(record->state!=ResponseState::ChainObserved&&journal_.transition(id,ResponseState::ChainObserved))++observed;
  }
  return observed;
}

std::size_t AiResponseService::observe_removed_chain_blocks(const std::vector<std::string> &hashes) {
  std::unordered_set<std::string> candidates;
  {
    std::lock_guard lock(observed_mutex_);
    for(const auto &hash:hashes) {
      const auto block=blocks_by_response_.find(hash);
      if(block==blocks_by_response_.end())continue;
      for(const auto &id:block->second) {
        candidates.insert(id);
        const auto appearances=response_blocks_.find(id);
        if(appearances!=response_blocks_.end()) {
          appearances->second.erase(hash);
          if(appearances->second.empty())response_blocks_.erase(appearances);
        }
      }
      blocks_by_response_.erase(block);
    }
  }
  std::size_t reorged=0;
  for(const auto &id:candidates) {
    bool remains=false;
    {std::lock_guard lock(observed_mutex_);const auto it=response_blocks_.find(id);remains=it!=response_blocks_.end()&&!it->second.empty();}
    if(!remains&&journal_.mark_response_reorged(id))++reorged;
  }
  return reorged;
}

bool stock_verify_escrow_delegation(std::string_view payout,
    const std::array<std::uint8_t, 32> &escrow, const std::array<std::uint8_t, 64> &signature) {
  return nexus_ai_verify_escrow_delegation(
      reinterpret_cast<const std::uint8_t *>(payout.data()), payout.size(),
      escrow.data(), signature.data()) == 0;
}

std::array<std::uint8_t, 32> stock_escrow_pubkey_from_secret(
    const std::array<std::uint8_t, 32> &secret) {
  std::array<std::uint8_t, 32> result{};
  if (nexus_ai_escrow_pubkey_from_secret(secret.data(), result.data()) != 0)
    throw std::invalid_argument("invalid existing escrow secret key");
  return result;
}

std::optional<std::array<std::uint8_t, 32>> stock_response_request_hash(
    std::span<const std::uint8_t> payload) {
  std::array<std::uint8_t,32> result{};
  if(nexus_ai_response_request_hash(payload.data(),payload.size(),result.data())!=0)return std::nullopt;
  return result;
}

namespace {
template<class F>
auto measured_phase(const AiResponseEffects &effects, std::string_view phase, F &&operation) {
  struct Timer {
    const AiResponseEffects &effects;
    std::string_view phase;
    std::chrono::steady_clock::time_point started{std::chrono::steady_clock::now()};
    ~Timer() noexcept {
      if (!effects.phase_timing) return;
      const auto ns=std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now()-started).count();
      try { effects.phase_timing(phase, static_cast<std::uint64_t>(ns)); } catch (...) {}
    }
  } timer{effects, phase};
  return std::forward<F>(operation)();
}

std::array<std::uint8_t, 73> commit_kev_decision(const opoi::KevDecisionTrace &capture) {
  const auto &prompt = capture.prompt;
  if (!prompt.sequence_roots || prompt.tokens.size() != prompt.prompt_positions)
    throw std::invalid_argument("Incomplete Kev-4B decision capture");
  const auto &sequence = *prompt.sequence_roots;
  std::array<std::uint8_t, 73> commitment{};
  if (nexus_ai_commit_kev_trace(
          prompt.prompt_positions,
          reinterpret_cast<const std::uint8_t *>(prompt.leaves.data()), prompt.leaves.size() * 32,
          reinterpret_cast<const std::uint8_t *>(sequence.data()), sequence.size() * 32,
          capture.answer.data(), capture.answer.size(), commitment.data()) != 0)
    throw std::runtime_error("Cannot commit the Kev-4B trace");
  return commitment;
}
std::u8string kev_replay_directory(std::filesystem::path journal) {
  journal += ".kev-replay";
  return journal.u8string();
}

void persist_kev_replay(const std::filesystem::path &journal, std::string_view txid,
                        const Request &request, std::span<const std::uint8_t> payload,
                        std::uint64_t daa, std::uint64_t expiry,
                        const opoi::KevDecisionTrace &capture) {
  const auto &prompt = capture.prompt;
  const auto count = prompt.prompt_positions;
  if (prompt.ubatch.size() != count ||
      std::any_of(prompt.ubatch.begin(), prompt.ubatch.end(), [](auto n) { return n == 0; }) ||
      std::any_of(prompt.tokens.begin(), prompt.tokens.end(), [](auto token) { return token < 0; }) ||
      capture.head_rows.size() != capture.positions.size() ||
      capture.positions.size() != static_cast<std::size_t>(capture.answer.at(4)) + 1 ||
      capture.positions.back() != count - 1)
    throw std::invalid_argument("Incomplete Kev-4B replay capture");
  for (std::size_t i = 0; i + 1 < capture.positions.size(); ++i) {
    std::uint32_t marker = 0;
    for (unsigned byte = 0; byte < 4; ++byte)
      marker |= std::uint32_t(capture.answer[5 + i * 4 + byte]) << (8 * byte);
    if (marker != capture.positions[i]) throw std::invalid_argument("Invalid Kev-4B marker row");
  }

  std::string record{"NXKR"};
  record.append(txid);
  append_le(record, daa, 8);
  append_le(record, expiry, 8);
  append_le(record, count, 4);
  append_le(record, payload.size(), 4);
  append_le(record, capture.answer.size(), 4);
  record.append(reinterpret_cast<const char *>(payload.data()), payload.size());
  record.append(reinterpret_cast<const char *>(capture.answer.data()), capture.answer.size());
  for (const auto token : prompt.tokens) append_le(record, static_cast<std::uint32_t>(token), 4);
  for (const auto size : prompt.ubatch) append_le(record, size, 4);
  for (const auto &leaf : prompt.leaves)
    record.append(reinterpret_cast<const char *>(leaf.data()), leaf.size());
  for (const auto &root : *prompt.sequence_roots)
    record.append(reinterpret_cast<const char *>(root.data()), root.size());
  for (const auto &row : capture.head_rows)
    for (const auto value : row) append_le(record, std::bit_cast<std::uint32_t>(value), 4);

  const auto dir = kev_replay_directory(journal);
  if (nexus_ai_kev_replay_record(reinterpret_cast<const std::uint8_t *>(dir.data()), dir.size(),
                                request.request_hash.data(),
                                reinterpret_cast<const std::uint8_t *>(record.data()),
                                record.size(), nullptr, nullptr) != 0)
    throw std::runtime_error("Cannot save the Kev-4B replay record");
}

} // namespace

namespace {
using KevHash = consensus::Hash;
using KevWeightRange = std::pair<std::uint64_t, std::uint64_t>;
constexpr std::size_t kev_position_leaves = 563;
constexpr std::size_t kev_sequence_leaves = 2304;

template<class Bytes>
void append_kev_bytes(std::string &out, const Bytes &bytes) {
  out.append(reinterpret_cast<const char *>(bytes.data()), bytes.size());
}
void append_kev_hashes(std::string &out, std::span<const KevHash> hashes) {
  out.append(reinterpret_cast<const char *>(hashes.data()), hashes.size_bytes());
}
std::span<const std::uint8_t> kev_bytes_of(const std::string &wire) {
  return {reinterpret_cast<const std::uint8_t *>(wire.data()), wire.size()};
}

void append_kev_weight_witness(std::string &witness, const model::ReadOnlyGguf &gguf,
    const model::SparseMerkleIndex &merkle, std::span<const KevWeightRange> weights) {
  using Hash = KevHash;
  const auto chunk_path = [&](std::uint64_t index) {
    const auto tile = gguf.read_tile(index / 32);
    std::array<Hash, 32> nodes{};
    for (std::size_t i = 0; i < nodes.size(); ++i)
      nodes[i] = consensus::blake3_hash(std::span(tile).subspan(i * 32, 32));
    std::vector<Hash> result;
    auto leaf = static_cast<std::size_t>(index % 32);
    for (auto width = nodes.size(); width > 1; width /= 2) {
      result.push_back(nodes[leaf ^ 1U]);
      for (std::size_t i = 0; i < width / 2; ++i)
        nodes[i] = consensus::hash_pair(nodes[i * 2], nodes[i * 2 + 1]);
      leaf /= 2;
    }
    const auto upper = merkle.tile_path(index / 32);
    result.insert(result.end(), upper.begin(), upper.end());
    return result;
  };
  append_le(witness, weights.size(), 4);
  for (const auto &[first, last] : weights) {
    append_le(witness, first, 8);
    append_le(witness, (last - first + 1) * 32, 4);
    for (auto tile = first / 32; tile <= last / 32; ++tile) {
      const auto bytes = gguf.read_tile(tile);
      const auto lo = std::max(first, tile * 32);
      const auto hi = std::min(last + 1, (tile + 1) * 32);
      append_kev_bytes(witness, std::span(bytes).subspan((lo - tile * 32) * 32, (hi - lo) * 32));
    }
    const auto first_path = chunk_path(first);
    const auto last_path = first == last ? first_path : chunk_path(last);
    std::vector<Hash> proof;
    auto lo = first, hi = last, nodes = gguf.chunk_count();
    for (std::size_t level = 0; nodes > 1; ++level) {
      if (lo % 2 == 1) proof.push_back(first_path.at(level));
      if (hi % 2 == 0 && hi + 1 < nodes) proof.push_back(last_path.at(level));
      lo /= 2;
      hi /= 2;
      nodes = (nodes + 1) / 2;
    }
    append_le(witness, proof.size(), 4);
    append_kev_hashes(witness, proof);
  }
}

std::vector<KevHash> kev_audit_roots(const opoi::TracedGeneration &trace,
                                     const H18DecisionAuditContext &context) {
  const auto count = trace.prompt_positions;
  if (count < 2 || count > 32768 || trace.tokens.size() != count || trace.ubatch.size() != count ||
      trace.leaves.size() != count * kev_position_leaves || !trace.sequence_roots ||
      trace.sequence_roots->size() != kev_sequence_leaves ||
      context.commitment.trace.prompt_positions != count || context.commitment.trace.total_positions != count)
    throw std::invalid_argument("Incomplete Kev-4B audit capture");
  std::vector<KevHash> roots(count + 2);
  if (nexus_ai_kev_replay_roots(count, reinterpret_cast<const std::uint8_t *>(trace.leaves.data()),
      trace.leaves.size() * sizeof(KevHash), reinterpret_cast<const std::uint8_t *>(trace.sequence_roots->data()),
      trace.sequence_roots->size() * sizeof(KevHash), reinterpret_cast<std::uint8_t *>(roots.data()),
      roots.size() * sizeof(KevHash)) != 0 || roots.back() != context.commitment.trace.root)
    throw std::runtime_error("Kev-4B audit capture has a different trace root");
  return roots;
}

std::string kev_audit_duty(const H18DecisionAuditContext &context, std::uint32_t count) {
  std::string duty;
  append_le(duty, context.accepted_daa, 8);
  append_kev_bytes(duty, context.response_id);
  append_kev_bytes(duty, context.draw_seed);
  append_kev_bytes(duty, context.commitment.trace.root);
  append_le(duty, count, 4);
  return duty;
}
} // namespace

std::vector<std::uint8_t> build_h18_kev_residual(
    RustProofVerifier &oracle, opoi::StockLlamaRuntime &runtime, const model::ReadOnlyGguf &gguf,
    const model::SparseMerkleIndex &merkle, std::span<const std::uint8_t> manifest,
    const opoi::KevDecisionTrace &capture, const H18DecisionAuditContext &context) {
  const auto &trace = capture.prompt;
  const auto count = trace.prompt_positions;
  const auto roots = kev_audit_roots(trace, context);
  const auto duty = kev_audit_duty(context, count);
  std::string request = "NXRP" + duty;
  append_le(request, count, 4);
  for (const auto token : trace.tokens) {
    if (token < 0) throw std::runtime_error("Invalid Kev-4B replay token");
    append_le(request, static_cast<std::uint32_t>(token), 4);
  }
  const auto plan = oracle.kev_residual(manifest, kev_bytes_of(request), false);
  if (plan.size() < 12 || std::string_view(reinterpret_cast<const char *>(plan.data()), 4) != "NXRC")
    throw std::runtime_error("Invalid Kev-4B residual plan");
  std::size_t offset = 4;
  const auto word = [&](unsigned width) {
    if (width > plan.size() - offset) throw std::runtime_error("Truncated residual plan");
    std::uint64_t value = 0;
    for (unsigned i = 0; i < width; ++i) value |= std::uint64_t(plan[offset++]) << (8 * i);
    return value;
  };
  const auto position = static_cast<std::uint32_t>(word(4));
  const auto leaf_count = word(4);
  if (position >= count || leaf_count < 3 || leaf_count > 4)
    throw std::runtime_error("Invalid Kev-4B residual capture dimensions");
  std::vector<std::pair<std::uint32_t, std::uint32_t>> points;
  for (std::size_t i = 0; i < leaf_count; ++i) {
    const auto leaf = word(4);
    if (leaf >= kev_position_leaves) throw std::runtime_error("Invalid Kev-4B residual leaf");
    points.emplace_back(position, static_cast<std::uint32_t>(leaf));
  }
  const auto ranges = word(4);
  if (ranges == 0 || ranges > 4) throw std::runtime_error("Invalid residual weight count");
  std::vector<std::pair<std::uint64_t, std::uint64_t>> weights;
  for (std::size_t i = 0; i < ranges; ++i) {
    const auto first = word(8);
    const auto last = word(8);
    if (first > last || last >= gguf.chunk_count() || last - first >= 4096)
      throw std::runtime_error("Invalid residual weight range");
    weights.emplace_back(first, last);
  }
  if (offset != plan.size()) throw std::runtime_error("Trailing residual plan data");

  const auto rows = runtime.replay_trace_multi(trace, points, 64U << 10);
  std::string witness = "NXRB" + duty;
  append_le(witness, static_cast<std::uint32_t>(trace.tokens[position]), 4);
  append_le(witness, trace.ubatch[position], 4);
  append_kev_bytes(witness, roots[count]);
  append_le(witness, count, 4);
  append_kev_hashes(witness, std::span(roots).first(count));
  append_le(witness, kev_position_leaves, 4);
  append_kev_hashes(witness, std::span(trace.leaves).subspan(position * kev_position_leaves, kev_position_leaves));
  append_le(witness, rows.size(), 4);
  for (const auto &row : rows) {
    append_le(witness, row.size(), 4);
    append_kev_bytes(witness, row);
  }

  append_kev_weight_witness(witness, gguf, merkle, weights);
  return oracle.kev_residual(manifest, kev_bytes_of(witness), true);
}

namespace {
std::vector<std::uint8_t> build_kev_sequence_audit(
    RustProofVerifier &oracle, opoi::StockLlamaRuntime &runtime, const model::ReadOnlyGguf &gguf,
    const model::SparseMerkleIndex &merkle, std::span<const std::uint8_t> manifest,
    const opoi::KevDecisionTrace &capture, const H18DecisionAuditContext &context,
    const H18AttentionPhase *attention) {
  const auto &trace = capture.prompt;
  const auto count = trace.prompt_positions;
  const auto roots = kev_audit_roots(trace, context);
  auto duty = kev_audit_duty(context, count);
  if (attention) {
    if (attention->path.size() > 16 || attention->parent_partials.size() > (112U << 10))
      throw std::invalid_argument("Invalid Kev-4B attention phase");
    append_le(duty, attention->path.size(), 4);
    for (const auto child : attention->path) append_le(duty, child, 8);
  }
  const auto exchange = [&](std::string_view magic, const std::string &body, bool build) {
    const auto frame = std::string(magic) + body;
    return attention ? oracle.kev_attention(manifest, kev_bytes_of(frame), build,
                                           build && attention->derive_pool_parent_root)
                     : oracle.kev_recurrent(manifest, kev_bytes_of(frame), build);
  };
  const auto plan = exchange(attention ? "NXAP" : "NXQP", duty, false);
  if (plan.size() < 12 ||
      std::string_view(reinterpret_cast<const char *>(plan.data()), 4) != (attention ? "NXAC" : "NXQC"))
    throw std::runtime_error("Invalid Kev-4B recurrent plan");
  std::size_t offset = 4;
  const auto word = [&](unsigned width) {
    if (width > plan.size() - offset) throw std::runtime_error("Truncated sequence audit plan");
    std::uint64_t value = 0;
    for (unsigned i = 0; i < width; ++i) value |= std::uint64_t(plan[offset++]) << (8 * i);
    return value;
  };
  const auto points_count = word(4);
  if (points_count == 0 || points_count > 32)
    throw std::runtime_error("Invalid sequence audit positional capture count");
  std::vector<std::pair<std::uint32_t, std::uint32_t>> points;
  for (std::size_t i = 0; i < points_count; ++i) {
    const auto position = word(4);
    const auto leaf = word(4);
    if (position >= count || leaf >= kev_position_leaves)
      throw std::runtime_error("Invalid sequence audit positional capture");
    points.emplace_back(static_cast<std::uint32_t>(position), static_cast<std::uint32_t>(leaf));
  }
  const auto spans_count = word(4);
  if (spans_count == 0 || spans_count > 3) throw std::runtime_error("Invalid sequence audit span count");
  std::vector<opoi::SequenceSpan> spans;
  std::uint32_t max_chunks = 0;
  for (std::size_t i = 0; i < spans_count; ++i) {
    const auto leaf = word(4);
    const auto total = word(8);
    const auto lo = word(8);
    const auto hi = word(8);
    if (leaf >= kev_sequence_leaves || total > (64U << 20) || lo >= hi || hi > total || lo % 1024 != 0)
      throw std::runtime_error("Invalid sequence audit sequence span");
    max_chunks = std::max(max_chunks, static_cast<std::uint32_t>((total + 1023) / 1024));
    spans.push_back({static_cast<std::uint32_t>(leaf), lo, hi});
  }
  const auto weights_count = word(4);
  if (weights_count > 6) throw std::runtime_error("Invalid sequence weight count");
  std::vector<KevWeightRange> weights;
  for (unsigned i = 0; i < weights_count; ++i) {
    const auto lo = word(8);
    const auto hi = word(8);
    if (lo > hi || hi >= gguf.chunk_count() || hi - lo >= 4096)
      throw std::runtime_error("Invalid sequence audit weight range");
    weights.emplace_back(lo, hi);
  }
  if (offset != plan.size()) throw std::runtime_error("Trailing sequence audit plan data");

  const auto rows = runtime.replay_trace_multi(trace, points, 64U << 10);
  const auto sequence = runtime.replay_sequence(trace, spans, max_chunks);
  std::string witness = duty;
  append_le(witness, count, 4);
  append_kev_hashes(witness, std::span(roots).first(count));
  append_le(witness, trace.sequence_roots->size(), 4);
  append_kev_hashes(witness, *trace.sequence_roots);
  append_le(witness, rows.size(), 4);
  for (std::size_t i = 0; i < rows.size(); ++i) {
    append_le(witness, kev_position_leaves, 4);
    append_kev_hashes(witness, std::span(trace.leaves).subspan(
        points[i].first * kev_position_leaves, kev_position_leaves));
    append_le(witness, rows[i].size(), 4);
    append_kev_bytes(witness, rows[i]);
  }
  append_le(witness, sequence.size(), 4);
  for (const auto &span : sequence) {
    append_le(witness, span.bytes.size(), 4);
    append_kev_bytes(witness, span.bytes);
    append_le(witness, span.chunk_cvs.size(), 4);
    append_kev_hashes(witness, span.chunk_cvs);
  }
  append_kev_weight_witness(witness, gguf, merkle, weights);
  if (attention) {
    append_le(witness, attention->parent_root.has_value(), 1);
    if (attention->parent_root) append_kev_bytes(witness, *attention->parent_root);
    append_le(witness, attention->parent_partials.size(), 4);
    if (!attention->parent_partials.empty()) append_kev_bytes(witness, attention->parent_partials);
  }
  return exchange(attention ? (attention->derive_pool_parent_root ? "NXAU" : "NXAB") : "NXQB",
                  witness, true);
}
} // namespace

std::vector<std::uint8_t> build_h18_kev_recurrent(
    RustProofVerifier &oracle, opoi::StockLlamaRuntime &runtime, const model::ReadOnlyGguf &gguf,
    const model::SparseMerkleIndex &merkle, std::span<const std::uint8_t> manifest,
    const opoi::KevDecisionTrace &capture, const H18DecisionAuditContext &context) {
  return build_kev_sequence_audit(oracle, runtime, gguf, merkle, manifest, capture, context, nullptr);
}

std::vector<std::uint8_t> build_h18_kev_attention(
    RustProofVerifier &oracle, opoi::StockLlamaRuntime &runtime, const model::ReadOnlyGguf &gguf,
    const model::SparseMerkleIndex &merkle, std::span<const std::uint8_t> manifest,
    const opoi::KevDecisionTrace &capture, const H18DecisionAuditContext &context,
    const H18AttentionPhase &phase) {
  return build_kev_sequence_audit(oracle, runtime, gguf, merkle, manifest, capture, context, &phase);
}

std::vector<std::vector<std::uint8_t>> build_h18_kev_trace(
    RustProofVerifier &oracle, opoi::StockLlamaRuntime &runtime, const model::ReadOnlyGguf &gguf,
    const model::SparseMerkleIndex &merkle, std::span<const std::uint8_t> manifest,
    const opoi::KevDecisionTrace &capture, const H18DecisionAuditContext &context,
    const std::array<std::uint8_t, 32> &request_hash) {
  using Phase = RustProofVerifier::KevTracePhase;
  const auto &trace = capture.prompt;
  const auto count = trace.prompt_positions;
  const auto roots = kev_audit_roots(trace, context);
  auto duty = kev_audit_duty(context, count);
  duty.insert(8 + 32, reinterpret_cast<const char *>(request_hash.data()), request_hash.size());
  const auto exchange = [&](std::string_view magic, const std::string &body, Phase phase) {
    const auto frame = std::string(magic) + body;
    return oracle.kev_trace(manifest, kev_bytes_of(frame), phase);
  };
  const auto read_word = [](std::span<const std::uint8_t> bytes, std::size_t &offset, unsigned width) {
    if (width > bytes.size() - offset) throw std::runtime_error("Truncated Kev-4B stage-2 frame");
    std::uint64_t value = 0;
    for (unsigned i = 0; i < width; ++i) value |= std::uint64_t(bytes[offset++]) << (8 * i);
    return value;
  };
  const auto framing = [](std::span<const std::uint8_t> bytes, std::string_view magic) {
    if (bytes.size() < 8 || std::string_view(reinterpret_cast<const char *>(bytes.data()), 4) != magic)
      throw std::runtime_error("Invalid Kev-4B stage-2 response");
  };
  const auto plan = exchange("NXTP", duty, Phase::Captures);
  framing(plan, "NXTC");
  std::size_t offset = 4;
  if (read_word(plan, offset, 4) != 2) throw std::runtime_error("Invalid stage-2 draw count");
  for (unsigned i = 0; i < 2; ++i) {
    (void)read_word(plan, offset, 8);
    (void)read_word(plan, offset, 4);
    (void)read_word(plan, offset, 8);
    (void)read_word(plan, offset, 4);
    for (unsigned optional = 0; optional < 2; ++optional) {
      const auto present = read_word(plan, offset, 1);
      if (present > 1) throw std::runtime_error("Invalid stage-2 capture flag");
      if (present) (void)read_word(plan, offset, 4);
    }
  }
  const auto prefix_position = read_word(plan, offset, 4);
  const auto prefix_token = read_word(plan, offset, 4);
  if (prefix_position >= count || trace.tokens[prefix_position] < 0 ||
      static_cast<std::uint32_t>(trace.tokens[prefix_position]) != prefix_token)
    throw std::runtime_error("Stage-2 replay is missing its request-bound token");
  const auto n_points = read_word(plan, offset, 4);
  if (n_points == 0 || n_points > 32) throw std::runtime_error("Invalid stage-2 capture count");
  std::vector<std::pair<std::uint32_t, std::uint32_t>> points;
  for (std::size_t i = 0; i < n_points; ++i) {
    const auto pos = read_word(plan, offset, 4);
    const auto leaf = read_word(plan, offset, 4);
    if (pos >= count || leaf >= kev_position_leaves) throw std::runtime_error("Invalid stage-2 capture location");
    points.emplace_back(static_cast<std::uint32_t>(pos), static_cast<std::uint32_t>(leaf));
  }
  if (offset != plan.size()) throw std::runtime_error("Trailing stage-2 capture plan");
  const auto rows = runtime.replay_trace_multi(trace, points, 64U << 10);
  auto witness = duty;
  append_le(witness, count, 4);
  append_kev_hashes(witness, std::span(roots).first(count));
  append_kev_bytes(witness, roots[count]);
  append_le(witness, count, 4);
  for (std::size_t i = 0; i < count; ++i) {
    if (trace.tokens[i] < 0) throw std::runtime_error("Invalid stage-2 replay token");
    append_le(witness, static_cast<std::uint32_t>(trace.tokens[i]), 4);
    append_le(witness, trace.ubatch[i], 4);
  }
  append_le(witness, rows.size(), 4);
  for (std::size_t i = 0; i < rows.size(); ++i) {
    append_le(witness, kev_position_leaves, 4);
    append_kev_hashes(witness, std::span(trace.leaves).subspan(
        points[i].first * kev_position_leaves, kev_position_leaves));
    append_le(witness, rows[i].size(), 4);
    append_kev_bytes(witness, rows[i]);
  }
  auto empty_weights = witness;
  append_le(empty_weights, 0, 4);
  const auto weight_plan = exchange("NXTF", empty_weights, Phase::Weights);
  framing(weight_plan, "NXTW");
  offset = 4;
  const auto n_weights = read_word(weight_plan, offset, 4);
  if (n_weights == 0 || n_weights > 32) throw std::runtime_error("Invalid stage-2 weight plan count");
  std::vector<KevWeightRange> weights;
  for (std::size_t i = 0; i < n_weights; ++i) {
    const auto lo = read_word(weight_plan, offset, 8);
    const auto hi = read_word(weight_plan, offset, 8);
    if (lo > hi || hi >= gguf.chunk_count() || hi - lo >= 4096)
      throw std::runtime_error("Invalid stage-2 weight range");
    weights.emplace_back(lo, hi);
  }
  if (offset != weight_plan.size()) throw std::runtime_error("Trailing stage-2 weight plan");
  append_kev_weight_witness(witness, gguf, merkle, weights);
  const auto output = exchange("NXTB", witness, Phase::Build);
  framing(output, "NXTO");
  offset = 4;
  const auto pieces = read_word(output, offset, 4);
  if (pieces == 0 || pieces > 3) throw std::runtime_error("Invalid stage-2 opening count");
  std::vector<std::vector<std::uint8_t>> result;
  for (std::size_t i = 0; i < pieces; ++i) {
    const auto size = read_word(output, offset, 4);
    if (size < 33 || size > (112U << 10) - 33 || size > output.size() - offset)
      throw std::runtime_error("Invalid stage-2 opening length");
    const auto view = std::span(output).subspan(offset, size);
    result.emplace_back(view.begin(), view.end());
    offset += size;
  }
  if (offset != output.size()) throw std::runtime_error("Trailing stage-2 opening data");
  return result;
}

PreparedH18DecisionAudit PreparedH18DecisionAudit::sign_verified(
    const H18DecisionAuditContext &context, H18AuditPiece piece, std::span<const std::uint8_t> opening,
    const std::array<std::uint8_t, 32> &secret, const std::vector<std::uint64_t> &path) {
  constexpr std::size_t overhead = 33 + 96;
  consensus::Hash expected_seed{};
  if (nexus_ai_audit_draw_seed(context.seed_block.data(), context.response_id.data(), expected_seed.data()) != 0 ||
      expected_seed != context.draw_seed)
    throw std::invalid_argument("H18 audit draw does not match the seed block");
  if (opening.size() < 34 || opening.size() > (112U << 10) - 33)
    throw std::invalid_argument("Invalid H18 audit body size");
  if (piece == H18AuditPiece::Attention &&
      nexus_ai_attention_phase_matches(opening.data(), opening.size(), context.response_id.data(),
                                        path.data(), path.size()) != 1)
    throw std::invalid_argument("H18 attention phase response or path mismatch");
  std::vector<std::uint8_t> payload(opening.size() + overhead);
  auto size = payload.size();
  if (nexus_ai_sign_kev_piece(secret.data(), context.escrow.data(), context.response_id.data(),
                            context.seed_block.data(), opening.data(), opening.size(),
                            payload.data(), &size, static_cast<std::uint8_t>(piece)) != 0 ||
      size != payload.size())
    throw std::runtime_error("Cannot sign verified H18 audit body");

  PreparedH18DecisionAudit audit;
  audit.transaction_.set_subnetworkid("0600000000000000000000000000000000000000");
  audit.transaction_.set_payload(encode_hex(payload));
  const auto id = consensus_transaction_id(audit.transaction_);
  if (!id) throw std::runtime_error("Cannot compute H18 audit transaction ID");
  audit.transaction_id_ = encode_hex(*id);
  audit.context_ = context;
  audit.piece_ = piece;
  audit.attention_path_ = path;
  return audit;
}

std::optional<RecoveredKevReplay> recover_h18_kev_replay(
    const std::filesystem::path &journal, const consensus::Hash &request,
    const consensus::Hash &escrow) {
  const auto dir = kev_replay_directory(journal);
  std::string id(64, '\0');
  struct ReplayBuffer {
    NexusH15Buffer raw{};
    ~ReplayBuffer() { nexus_h15_buffer_free(raw); }
  } buffer;
  const auto rc = nexus_ai_kev_replay_record(
      reinterpret_cast<const std::uint8_t *>(dir.data()), dir.size(), request.data(),
      nullptr, 0, reinterpret_cast<std::uint8_t *>(id.data()), &buffer.raw);
  if (rc == 1) return std::nullopt;
  if (rc != 0) throw std::runtime_error("Cannot recover the Kev-4B replay record");

  // The bridge validates the full layout, request binding, transaction ID and
  // record digest. Check the signature and recalculate the commitment before
  // handing a restored capture to an audit producer.
  std::span<const std::uint8_t> bytes(buffer.raw.data, buffer.raw.length);
  const auto take = [&](std::size_t n) {
    if (n > bytes.size()) throw std::runtime_error("Truncated Kev-4B replay record");
    const auto value = bytes.first(n);
    bytes = bytes.subspan(n);
    return value;
  };
  const auto word = [&](std::size_t n) {
    const auto value = take(n);
    std::uint64_t parsed = 0;
    for (std::size_t i = 0; i < n; ++i) parsed |= std::uint64_t(value[i]) << (8 * i);
    return parsed;
  };
  take(68);
  RecoveredKevReplay record;
  record.response_id = std::move(id);
  record.response_daa = word(8);
  record.response_deadline_daa = word(8);
  const auto count = static_cast<std::uint32_t>(word(4));
  const auto signed_size = word(4);
  const auto answer_size = word(4);
  const auto payload = take(signed_size);
  if (!stock_verify_response_signature(payload, request, escrow))
    throw std::runtime_error("Invalid Kev-4B replay response signature");
  const auto commitment = stock_response_trace_v2(payload);
  if (!commitment || !commitment->tokens_root)
    throw std::runtime_error("Kev-4B replay response has no decision commitment");
  record.commitment = *commitment;
  auto &capture = record.capture;
  auto &prompt = capture.prompt;
  prompt.prompt_positions = count;
  const auto answer = take(answer_size);
  capture.answer.assign(answer.begin(), answer.end());
  prompt.tokens.resize(count);
  prompt.ubatch.resize(count);
  for (auto &token : prompt.tokens) {
    token = std::bit_cast<std::int32_t>(static_cast<std::uint32_t>(word(4)));
    if (token < 0) throw std::runtime_error("Invalid Kev-4B replay token");
  }
  for (auto &batch : prompt.ubatch) {
    batch = static_cast<std::uint32_t>(word(4));
    if (!batch) throw std::runtime_error("Invalid Kev-4B replay batch");
  }
  const auto load_hashes = [&](auto &hashes, std::size_t length) {
    hashes.resize(length);
    const auto encoded = take(length * 32);
    std::memcpy(hashes.data(), encoded.data(), encoded.size());
  };
  load_hashes(prompt.leaves, count * kev_position_leaves);
  load_hashes(prompt.sequence_roots.emplace(), kev_sequence_leaves);
  const auto expected = commit_kev_decision(capture);
  if (record.commitment.trace.stage != expected[40] ||
      !std::equal(record.commitment.trace.root.begin(), record.commitment.trace.root.end(),
                  expected.begin()) ||
      !std::equal(record.commitment.tokens_root->begin(), record.commitment.tokens_root->end(),
                  expected.begin() + 41))
    throw std::runtime_error("Kev-4B replay capture does not match the signed commitment");
  for (unsigned marker = 0; marker < answer[4]; ++marker) {
    std::uint32_t position = 0;
    for (unsigned byte = 0; byte < 4; ++byte)
      position |= std::uint32_t(answer[5 + marker * 4 + byte]) << (8 * byte);
    capture.positions.push_back(position);
  }
  capture.positions.push_back(count - 1);
  capture.head_rows.resize(capture.positions.size());
  for (auto &row : capture.head_rows)
    for (auto &value : row)
      value = std::bit_cast<float>(static_cast<std::uint32_t>(word(4)));

  if (!bytes.empty()) throw std::runtime_error("Trailing Kev-4B replay record data");
  return record;
}

std::vector<std::uint8_t> build_h18_kev_pool_decision(
    RustProofVerifier &oracle, std::span<const std::uint8_t> manifest,
    const opoi::KevDecisionTrace &capture, const H18DecisionAuditContext &context) {
  const auto &prompt = capture.prompt;
  if (!context.commitment.tokens_root || !prompt.sequence_roots ||
      prompt.prompt_positions < 2 || prompt.prompt_positions > 2048 ||
      prompt.ubatch.size() != prompt.prompt_positions ||
      prompt.leaves.size() != prompt.prompt_positions * kev_position_leaves ||
      prompt.sequence_roots->size() != kev_sequence_leaves ||
      capture.answer.size() < 13 || capture.answer.size() > 2045 ||
      capture.head_rows.size() != static_cast<std::size_t>(capture.answer[4]) + 1)
    throw std::invalid_argument("Incomplete Kev-4B pool decision capture");

  std::string frame{"NXKB"};
  append_le(frame, context.accepted_daa, 8);
  append_kev_bytes(frame, context.response_id);
  append_kev_bytes(frame, context.draw_seed);
  append_kev_bytes(frame, context.commitment.trace.root);
  append_kev_bytes(frame, *context.commitment.tokens_root);
  append_le(frame, prompt.prompt_positions, 4);
  append_le(frame, capture.answer.size(), 4);
  append_kev_bytes(frame, capture.answer);
  for (const auto batch : prompt.ubatch) append_le(frame, batch, 4);
  append_kev_hashes(frame, prompt.leaves);
  append_kev_hashes(frame, *prompt.sequence_roots);
  for (const auto &row : capture.head_rows)
    for (const auto value : row) append_le(frame, std::bit_cast<std::uint32_t>(value), 4);
  return oracle.kev_pool_decision(manifest, kev_bytes_of(frame));
}

std::vector<std::uint8_t> load_h18_kev_manifest(const std::filesystem::path &manifest_path) {
  std::ifstream manifest_file(manifest_path, std::ios::binary);
  if (!manifest_file) throw std::runtime_error("Cannot open the H18 Tier 0 attention manifest");
  std::vector<std::uint8_t> manifest((1U << 20) + 1);
  manifest_file.read(reinterpret_cast<char *>(manifest.data()), static_cast<std::streamsize>(manifest.size()));
  if (!manifest_file.eof() || manifest_file.bad())
    throw std::runtime_error("Cannot read a bounded H18 Tier 0 attention manifest");
  manifest.resize(static_cast<std::size_t>(manifest_file.gcount()));
  return manifest;
}

std::uint32_t check_h18_kev_capture(RustProofVerifier &oracle,
    opoi::StockLlamaRuntime &runtime, const std::filesystem::path &manifest_path) {
  const auto manifest = load_h18_kev_manifest(manifest_path);
  const auto layout = oracle.kev_manifest_plan(manifest);
  const std::vector<std::uint8_t> request{
      'K','X','D','Q',1,0,1,0,0,0,'s',1,0,0,0,'q',1,1,0,'a',1,0,'d'};
  const auto plan = oracle.render_decision({}, request);

  runtime.configure_kev(manifest, layout, 2048);
  const auto capture = runtime.trace_kev_plan(plan);
  if (capture.answer.size() != 13 || !capture.prompt.sequence_roots ||
      capture.prompt.sequence_roots->size() != 2304)
    throw std::runtime_error("Kev-4B returned an incomplete decision trace");
  return capture.prompt.prompt_positions;
}

std::vector<PreparedH18DecisionAudit> prepare_h18_kev_replay_audit(
    RustProofVerifier &oracle, opoi::StockLlamaRuntime &runtime, const model::ReadOnlyGguf &gguf,
    const model::SparseMerkleIndex &merkle, std::span<const std::uint8_t> manifest,
    const opoi::KevDecisionTrace &capture, const H18DecisionAuditContext &context,
    const std::array<std::uint8_t, 32> &request, const std::array<std::uint8_t, 32> &secret,
    H18AuditPiece piece, const H18AttentionPhase &attention) {
  if (context.accepted_daa < consensus::h18_activation_daa)
    throw std::invalid_argument("Invalid H18 audit duty era");
  ::keryx::nexus::ai::OpeningReplayBoundary::checkpoint();
  std::vector<std::vector<std::uint8_t>> bodies;
  switch (piece) {
    case H18AuditPiece::Trace:
      bodies = build_h18_kev_trace(oracle, runtime, gguf, merkle, manifest, capture, context, request);
      break;
    case H18AuditPiece::Attention:
      bodies.push_back(build_h18_kev_attention(oracle, runtime, gguf, merkle, manifest, capture, context, attention));
      break;
    case H18AuditPiece::Recurrent:
      bodies.push_back(build_h18_kev_recurrent(oracle, runtime, gguf, merkle, manifest, capture, context));
      break;
    case H18AuditPiece::Residual:
      bodies.push_back(build_h18_kev_residual(oracle, runtime, gguf, merkle, manifest, capture, context));
      break;
    case H18AuditPiece::Decision:
      throw std::invalid_argument("Decision openings require the dedicated commitment verifier");
  }
  std::vector<PreparedH18DecisionAudit> prepared;
  for (const auto &body : bodies)
    prepared.push_back(PreparedH18DecisionAudit::sign_verified(context, piece, body, secret, attention.path));
  return prepared;
}

PreparedH18DecisionAudit prepare_h18_decision_audit(
    const H18DecisionAuditContext &context, std::span<const std::uint8_t> opening,
    const std::array<std::uint8_t, 32> &secret, RustProofVerifier &verifier) {
  constexpr std::size_t envelope_and_signature = 33 + 96;
  constexpr std::size_t max_body = 112U << 10;
  const auto &trace = context.commitment.trace;
  if (context.accepted_daa < consensus::h18_activation_daa ||
      trace.stage != 2 || !context.commitment.tokens_root ||
      trace.prompt_positions < 2 || trace.prompt_positions != trace.total_positions ||
      opening.size() < 34 || opening.size() > max_body - 33)
    throw std::invalid_argument("Invalid H18 decision audit dimensions");
  std::vector<std::uint8_t> payload(opening.size() + envelope_and_signature);
  auto size = payload.size();
  if (nexus_ai_sign_kev_opening(secret.data(), context.escrow.data(), context.response_id.data(),
                                context.seed_block.data(), opening.data(), opening.size(),
                                payload.data(), &size) != 0 || size != payload.size())
    throw std::runtime_error("Cannot sign H18 decision opening for the requested duty");

  std::string frame{"NXKS"};
  const auto append_hash = [&](const auto &hash) {
    frame.append(reinterpret_cast<const char *>(hash.data()), hash.size());
  };
  append_le(frame, context.accepted_daa, 8);
  append_hash(context.response_id);
  append_hash(context.draw_seed);
  append_hash(trace.root);
  append_hash(*context.commitment.tokens_root);
  append_le(frame, trace.prompt_positions, 4);
  append_le(frame, trace.total_positions, 4);
  append_hash(context.seed_block);
  append_hash(context.escrow);
  frame.append(reinterpret_cast<const char *>(payload.data()), payload.size());
  verifier.verify_signed_decision({reinterpret_cast<const std::uint8_t *>(frame.data()), frame.size()});

  PreparedH18DecisionAudit audit;
  audit.transaction_.set_subnetworkid("0600000000000000000000000000000000000000");
  audit.transaction_.set_payload(encode_hex(payload));
  const auto id = consensus_transaction_id(audit.transaction_);
  if (!id) throw std::runtime_error("Cannot compute H18 audit transaction ID");
  audit.transaction_id_ = encode_hex(*id);
  audit.context_ = context;
  return audit;
}

ServeResult AiResponseService::serve(const protowire::RpcTransaction &tx, std::uint64_t daa,
    const std::vector<ServiceProvider> &providers, const AiResponseEffects &effects,
    std::optional<std::uint64_t> deadline, std::optional<std::uint64_t> current_daa) {
  if (!effects.submit || !effects.reconcile) return ServeResult::Failed;
  std::string why;
  auto parsed = parse_request(tx, daa, &why, config_.network);
  if (!parsed) return ServeResult::Failed;
  if (!stock_verify_escrow_delegation(config_.payout_address, config_.escrow_pubkey,
                                      config_.delegation_signature)) return ServeResult::Failed;
  if (parsed->model_id != config_.model_id) return ServeResult::NotAssigned;
  if (parsed->is_decision) {
    if (parsed->model_id != kev_4b_model_id || !config_.native_h15 ||
        !effects.infer_decision || !effects.persist_decision || !effects.request_admission ||
        daa < config_.private_inline_activation_daa)
      return ServeResult::Failed;
  } else if (!effects.infer || !effects.publish_and_readback) {
    return ServeResult::Failed;
  }
  const auto id = parsed->stable_id;
  auto expiry = deadline.value_or(parsed->observed_daa > UINT64_MAX - stock_response_window_daa
      ? UINT64_MAX : parsed->observed_daa + stock_response_window_daa);
  // With a canonical admission source, a legacy estimate cannot expire an H15 duty.
  if(effects.request_admission)expiry=UINT64_MAX;
  std::uint64_t admission_daa = 0;
  auto now_daa=[&] {
    auto value=effects.current_daa?effects.current_daa():current_daa.value_or(daa);
    return std::max({value, daa, admission_daa});
  };
  auto admission_state = AiRequestAdmission::State::Unavailable;
  const auto refresh_admission=[&]() {
    if(!effects.request_admission)return false;
    const auto status=effects.request_admission(id);
    admission_state = status.state;
    if (parsed->is_decision) admission_daa = std::max(admission_daa, status.virtual_daa);
    if(status.state==AiRequestAdmission::State::Awaiting)
      expiry=status.deadline_daa?status.deadline_daa:UINT64_MAX;
    if(status.state!=AiRequestAdmission::State::Closed)return false;
    (void)journal_.begin(id);
    if(!journal_.transition(id,ResponseState::RequestClosed)) {
      const auto old=journal_.get(id);
      return old && old->state==ResponseState::RequestClosed;
    }
    return true;
  };
  if(const auto old=journal_.get(id)) {
    if(old->state==ResponseState::RpcAcknowledged || old->state==ResponseState::ChainObserved || old->state==ResponseState::Finalized)
      return ServeResult::Duplicate;
    if(old->state==ResponseState::RequestClosed)return ServeResult::NotAwaited;
    if(old->state==ResponseState::Expired)return ServeResult::Expired;
    if((old->state==ResponseState::Submitting || old->state==ResponseState::UnknownAfterTimeout) &&
        !old->transaction_id.empty() && effects.reconcile(old->transaction_id)) {
      (void)journal_.transition(id,ResponseState::RpcAcknowledged);return ServeResult::Duplicate;
    }
  }
  if(refresh_admission())return ServeResult::NotAwaited;
  const auto assignment = classify_assignment(*parsed, config_.service_identity,
      hex_encode(config_.escrow_pubkey.data(), config_.escrow_pubkey.size()), config_.tier, providers);
  if (config_.native_h15 && parsed->is_private && (parsed->is_decision || effects.recover_traced)) {
    std::optional<std::string> saved;
    try {
      if (parsed->is_decision) {
        const auto replay = recover_h18_kev_replay(config_.journal_path, parsed->request_hash,
                                                  config_.escrow_pubkey);
        if (replay) saved = replay->response_id;
      }
      if (!saved && effects.recover_traced) saved = effects.recover_traced(parsed->request_hash);
    } catch (...) {
      return ServeResult::Failed;
    }
    if (saved) {
      (void)journal_.begin(id);const auto old=journal_.get(id);
      if(old&&(old->state==ResponseState::RpcAcknowledged||old->state==ResponseState::ChainObserved||old->state==ResponseState::Finalized))return ServeResult::Duplicate;
      if(!journal_.recover_persisted_response(id,*saved))return ServeResult::Failed;
      if(effects.reconcile(*saved)){(void)journal_.transition(id,ResponseState::RpcAcknowledged);return ServeResult::Duplicate;}
      if(!effects.request_admission && now_daa()>expiry) {
        (void)journal_.transition(id,ResponseState::Expired);return ServeResult::Expired;
      }
      return ServeResult::WaitingReconciliation;
    }
  }
  if (parsed->is_decision && admission_state != AiRequestAdmission::State::Awaiting)
    return ServeResult::WaitingReconciliation;
  if (!journal_.begin(id)) {
    const auto old = journal_.get(id);
    if (!old) return ServeResult::Failed;
    bool reset_done = false;
    if (old->state == ResponseState::Submitting || old->state == ResponseState::UnknownAfterTimeout) {
      if (old->transaction_id.empty()) return ServeResult::WaitingReconciliation;
      if (effects.reconcile(old->transaction_id)) {
        (void)journal_.transition(id, ResponseState::RpcAcknowledged);
        return ServeResult::Duplicate;
      }
      if(!effects.request_admission && now_daa()>expiry) {
        (void)journal_.transition(id,ResponseState::Expired);return ServeResult::Expired;
      }
      return ServeResult::WaitingReconciliation;
    }
    if (old->state == ResponseState::ChainObserved) return ServeResult::Duplicate;
    // A failed send is not a served obligation. Restart must not turn a known
    // rejection into the same successful duplicate result used for an ACK.
    if (old->state == ResponseState::RpcRejected || old->state == ResponseState::Failed)
      return ServeResult::Failed;
    if (old->state == ResponseState::ResponseReorged) {
      if (old->transaction_id.empty()) return ServeResult::WaitingReconciliation;
      if (effects.reconcile(old->transaction_id)) return ServeResult::WaitingReconciliation;
      if (!journal_.reset_pre_submission(id)) return ServeResult::WaitingReconciliation;
      reset_done = true;
    }
    if(old->state==ResponseState::NotAssigned&&assignment==Assignment::PrivateRecipient&&old->transaction_id.empty()){
      if(!journal_.reconsider_unsubmitted_not_assigned(id))return ServeResult::WaitingReconciliation;
      reset_done=true;
    }
    if (terminal(old->state)&&!reset_done) return ServeResult::Duplicate;
    if (!reset_done && !journal_.reset_pre_submission(id)) return ServeResult::WaitingReconciliation;
  }

  if (assignment == Assignment::NotAssigned) {
    (void)journal_.transition(id, ResponseState::NotAssigned); return ServeResult::NotAssigned;
  }
  if (assignment == Assignment::Invalid || !journal_.transition(id, ResponseState::Assigned)) {
    (void)journal_.transition(id, ResponseState::Failed); return ServeResult::Failed;
  }
  if (effects.assigned) effects.assigned(id);
  if (now_daa() > expiry) { (void)journal_.transition(id, ResponseState::Expired); return ServeResult::Expired; }
  auto payload = decode_hex(tx.payload());
  if (!payload || !journal_.transition(id, ResponseState::RequestValidated)) {
    (void)journal_.transition(id, ResponseState::Failed); return ServeResult::Failed;
  }
  const auto h15_active = [&](std::uint64_t daa) {
    return (protocol::flags(config_.network, daa) & protocol::h15_flag) != 0;
  };
  const bool native_capable=config_.native_h15 && (parsed->is_decision
      ? bool(effects.infer_decision && effects.persist_decision)
      : bool(effects.infer_traced && effects.persist_trace));
  const auto require_era=[&](std::uint64_t at) {if(h15_active(at)&&!native_capable)throw std::runtime_error("H15 native audit runtime unavailable");};
  try { require_era(now_daa()); }
  catch (...) { (void)journal_.transition(id, ResponseState::Failed); return ServeResult::Failed; }
  std::vector<std::uint8_t> prompt_bytes; bool is_private = false;
  const int open_rc = measured_phase(effects,"request_open",[&] {
    return stock_open_request(*payload, config_.escrow_secret, prompt_bytes, is_private);
  });
  if (open_rc == 1) { (void)journal_.transition(id, ResponseState::NotAssigned); return ServeResult::NotAssigned; }
  if (open_rc != 0 || is_private != parsed->is_private) { (void)journal_.transition(id, ResponseState::Failed); return ServeResult::Failed; }
  std::string prompt;
  try {
    prompt = is_private
        ? prompt_from_private(prompt_bytes) : std::string(prompt_bytes.begin(), prompt_bytes.end());
  }
  catch (const std::exception &e) {
    if (effects.submission_diagnostic) effects.submission_diagnostic("", 0, std::string("prompt_exception: ") + e.what(), "");
    (void)journal_.transition(id, ResponseState::Failed); return ServeResult::Failed;
  }
  catch (...) { (void)journal_.transition(id, ResponseState::Failed); return ServeResult::Failed; }
  (void)journal_.transition(id, ResponseState::Inferencing);
  std::string answer;std::optional<AiTracedAnswer> traced;
  std::optional<opoi::KevDecisionTrace> decision;
  try { answer = measured_phase(effects,"inference",[&] {
    if (parsed->is_decision) {
      decision.emplace(effects.infer_decision(prompt, *parsed));
      traced.emplace();
      traced->commitment = commit_kev_decision(*decision);
      traced->sealed_plaintext.resize(2053);
      auto size = traced->sealed_plaintext.size();
      if (nexus_ai_wrap_kev_answer(decision->answer.data(), decision->answer.size(),
                                  traced->commitment.data(), traced->commitment.size(),
                                  traced->sealed_plaintext.data(), &size) != 0 ||
          size > traced->sealed_plaintext.size())
        throw std::runtime_error("Invalid Kev-4B decision or commitment");
      traced->sealed_plaintext.resize(size);
      return std::string{}; // A decision carries zero response words.
    }
    if(is_private&&h15_active(now_daa())){traced=effects.infer_traced(prompt,parsed->max_tokens,parsed->request_hash);return traced->answer;}
    return effects.infer(prompt, parsed->max_tokens);
  }); }
  catch (const std::exception &e) {
    if (effects.submission_diagnostic) {
      effects.submission_diagnostic("", 0, std::string("inference_exception: ") + e.what(), "");
    }
    (void)journal_.transition(id, ResponseState::Failed);
    return ServeResult::Failed;
  }
  catch (...) {
    if (effects.submission_diagnostic) {
      effects.submission_diagnostic("", 0, "inference_exception: unknown", "");
    }
    (void)journal_.transition(id, ResponseState::Failed);
    return ServeResult::Failed;
  }
  // Official miner 4ebf4bc: cap AiRequest answer bytes on a UTF-8 boundary.
  // Apply before publishing/signing so CID, word count and signed body remain consistent.
  const auto cap = nexus_ai_max_answer_len(parsed->max_tokens);
  if(traced&&answer.size()>cap){(void)journal_.transition(id,ResponseState::Failed);return ServeResult::Failed;}
  if (answer.size() > cap) {
    auto end = static_cast<std::size_t>(cap);
    while (end > 0 && (static_cast<unsigned char>(answer[end]) & 0xc0U) == 0x80U) --end;
    answer.resize(end);
  }
  if (answer.empty() && !parsed->is_decision) { (void)journal_.transition(id, ResponseState::Failed); return ServeResult::Failed; }
  const auto response_daa=now_daa();
  try { require_era(response_daa);if(is_private&&h15_active(response_daa)&&!traced)throw std::runtime_error("H15 crossed during untraced generation"); }
  catch (...) { (void)journal_.transition(id, ResponseState::Failed); return ServeResult::Failed; }
  if (response_daa > expiry) { (void)journal_.transition(id, ResponseState::Expired); return ServeResult::Expired; }
  (void)journal_.transition(id, ResponseState::ResponsePrepared);
  const std::span<const std::uint8_t> answer_bytes(reinterpret_cast<const std::uint8_t *>(answer.data()), answer.size());
  std::vector<std::uint8_t> private_body;
  std::array<std::uint8_t, 34> cid{};
  const bool inline_private = is_private && response_daa >= config_.private_inline_activation_daa;
  try {
    if (is_private) {
      private_body = measured_phase(effects,"private_seal",[&] {
        return stock_seal_private_response(*payload, parsed->request_hash, config_.escrow_secret, traced?std::span<const std::uint8_t>(traced->sealed_plaintext):answer_bytes);
      });
      if (inline_private) cid = sha256_multihash(private_body);
      else cid = measured_phase(effects,"ipfs_publish_readback",[&] {return effects.publish_and_readback(private_body);});
    } else {
      cid = measured_phase(effects,"ipfs_publish_readback",[&] {return effects.publish_and_readback(answer_bytes);});
    }
  } catch (...) { (void)journal_.transition(id, ResponseState::Failed); return ServeResult::Failed; }
  if (decision) {
    if (refresh_admission()) return ServeResult::NotAwaited;
    if (admission_state != AiRequestAdmission::State::Awaiting)
      return ServeResult::WaitingReconciliation;
    if (now_daa() > expiry) {
      (void)journal_.transition(id, ResponseState::Expired);
      return ServeResult::Expired;
    }
  }
  if (response_daa >= config_.signed_response_activation_daa) {
    auto signed_payload = measured_phase(effects,"response_sign",[&] {
      if(traced){
        std::vector<std::uint8_t> result(1U<<20);std::size_t n=result.size();
        const auto rc=nexus_ai_build_signed_native_response(parsed->request_hash.data(),config_.escrow_secret.data(),cid.data(),response_daa,
          answer_bytes.data(),answer_bytes.size(),inline_private?private_body.data():nullptr,inline_private?private_body.size():0,result.data(),&n,
          traced->commitment.data(),traced->commitment.size(),config_.network=="mainnet"?0:1);
        if(rc!=0||n>result.size())throw std::runtime_error("native traced response construction failed");
        result.resize(n);return result;
      }
      return stock_build_signed_response(parsed->request_hash, config_.escrow_secret, cid, response_daa,
          answer_bytes, inline_private ? std::span<const std::uint8_t>(private_body) : std::span<const std::uint8_t>{});
    });
    const bool response_valid = measured_phase(effects,"response_verify",[&] {
      return stock_verify_built_response(signed_payload, parsed->request_hash,
          config_.escrow_pubkey, inline_private ? std::span<const std::uint8_t>(private_body) : std::span<const std::uint8_t>{});
    });
    if (!response_valid) {
      (void)journal_.transition(id, ResponseState::Failed); return ServeResult::Failed;
    }
    (void)journal_.transition(id, ResponseState::ResponseSigned);
    (void)journal_.transition(id, ResponseState::ResponsePublished);
    protowire::RpcTransaction response;
    response.set_version(0); response.set_locktime(0); response.set_subnetworkid("0400000000000000000000000000000000000000");
    response.set_gas(0); response.set_payload(encode_hex(signed_payload));
    if (!journal_.transition(id, ResponseState::TransactionPrepared)) { (void)journal_.transition(id, ResponseState::Failed); return ServeResult::Failed; }
    const auto txid = measured_phase(effects,"transaction_build",[&] {return official_txid(response);});
    if (decision) {
      if (refresh_admission()) return ServeResult::NotAwaited;
      if (admission_state != AiRequestAdmission::State::Awaiting)
        return ServeResult::WaitingReconciliation;
    }
    if(now_daa()>expiry){(void)journal_.transition(id,ResponseState::Expired);return ServeResult::Expired;}
    try { require_era(now_daa()); }
    catch (...) { (void)journal_.transition(id, ResponseState::Failed); return ServeResult::Failed; }
    try {
      if (decision) {
        effects.persist_decision(txid, signed_payload, response_daa, expiry, *parsed, *decision);
        persist_kev_replay(config_.journal_path, txid, *parsed, signed_payload, response_daa, expiry, *decision);
      }
      else if (traced) effects.persist_trace(txid, signed_payload, response_daa, expiry);
    } catch (...) {
      (void)journal_.transition(id, ResponseState::Failed);
      return ServeResult::Failed;
    }
    if (!journal_.transition(id, ResponseState::Submitting, txid)) return ServeResult::Failed;
    // The node may see a DAG request before its private-request admission index is
    // populated. Stock retains the signed transaction and retries at 3 s, at most
    // 100 times. Retry ONLY that exact policy error for our verified private body.
    // SUBMITTING remains durable throughout: a crash must reconcile this txid,
    // never infer/sign another answer. No GPU allocation is held by this loop.
    const auto pending_context_error = "the AiResponse for request " +
        hex_encode(parsed->request_hash.data(), parsed->request_hash.size()) +
        " carries an inline body, but that is not a pending private request naming this responder";
    constexpr std::uint32_t max_attempts = 100;
    for (std::uint32_t attempt = 1; attempt <= max_attempts; ++attempt) {
      if(refresh_admission())return ServeResult::NotAwaited;
      if (decision && admission_state != AiRequestAdmission::State::Awaiting)
        return ServeResult::WaitingReconciliation;
      if (now_daa() > expiry) {
        (void)journal_.transition(id, ResponseState::Expired); return ServeResult::Expired;
      }
      try { require_era(now_daa()); }
      catch (...) { (void)journal_.transition(id, ResponseState::Failed); return ServeResult::Failed; }
      const auto result = measured_phase(effects,"submit_rpc",[&] {return effects.submit(response, txid);});
      const bool retryable = inline_private &&
          result.state == AiResponseEffects::SubmitResult::State::Rejected &&
          (result.detail == pending_context_error ||
           result.detail == "Rejected transaction " + txid + ": " + pending_context_error);
      if (effects.submission_diagnostic) {
        effects.submission_diagnostic(txid, attempt,
            result.state == AiResponseEffects::SubmitResult::State::Acknowledged ? "RPC_ACKNOWLEDGED" :
            result.state == AiResponseEffects::SubmitResult::State::Unknown ? "RPC_OUTCOME_UNKNOWN" :
            retryable ? "PRIVATE_REQUEST_CONTEXT_PENDING" : "RPC_REJECTED_PERMANENT_OR_UNCLASSIFIED",
            sha256_hex(result.detail));
      }
      if (result.state == AiResponseEffects::SubmitResult::State::Acknowledged) {
        (void)journal_.transition(id, ResponseState::RpcAcknowledged); return ServeResult::Submitted;
      }
      if (result.state == AiResponseEffects::SubmitResult::State::Unknown) {
        (void)journal_.transition(id, ResponseState::UnknownAfterTimeout);
        return ServeResult::WaitingReconciliation;
      }
      if (!retryable || attempt == max_attempts || !effects.wait_before_retry) {
        (void)journal_.transition(id, ResponseState::RpcRejected); return ServeResult::Failed;
      }
      if (!measured_phase(effects,"admission_retry_wait",[&] {return effects.wait_before_retry(3000);})) {
        // Preserve the last transaction identity on cooperative cancellation.
        // Startup reconciliation must resolve it before any new side effect.
        return ServeResult::WaitingReconciliation;
      }
    }
  }
  // The pre-service-bond era response is unsigned v1 in stock. It is intentionally not enabled
  // by this service adapter: this worker supports the current signed service era only.
  (void)journal_.transition(id, ResponseState::Failed);
  return ServeResult::Failed;
}

std::array<std::uint8_t, 34> ipfs_publish_and_readback(std::string_view api_url,
    std::span<const std::uint8_t> body) {
  static const int initialized = [] { return curl_global_init(CURL_GLOBAL_DEFAULT); }();
  if(initialized!=CURLE_OK)throw std::runtime_error("curl global initialization failed");
  const auto publication_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(30);
  // Validate the complete URL, not a prefix which could contain userinfo or
  // a different authority. Never inherit proxy settings for the loopback API.
  std::unique_ptr<CURLU,decltype(&curl_url_cleanup)> url_parts(curl_url(),curl_url_cleanup);
  const std::string base(api_url);
  if(!url_parts || curl_url_set(url_parts.get(),CURLUPART_URL,base.c_str(),0)!=CURLUE_OK)
    throw std::invalid_argument("invalid local IPFS API URL");
  const auto part=[&](CURLUPart field) {
    char *raw=nullptr;const auto rc=curl_url_get(url_parts.get(),field,&raw,0);
    std::unique_ptr<char,decltype(&curl_free)> text(raw,curl_free);
    return rc==CURLUE_OK&&raw?std::string(raw):std::string{};
  };
  const auto port=part(CURLUPART_PORT),path=part(CURLUPART_PATH);
  if(part(CURLUPART_SCHEME)!="http" || part(CURLUPART_HOST)!="127.0.0.1" || port.empty() ||
     !part(CURLUPART_USER).empty() || !part(CURLUPART_PASSWORD).empty() ||
     !part(CURLUPART_QUERY).empty() || !part(CURLUPART_FRAGMENT).empty() ||
     (path!="/"&&!path.empty()) || base.find_first_of("\r\n")!=std::string::npos)
    throw std::invalid_argument("IPFS API must be explicitly configured on numeric loopback");
  // One handle per calling thread; reset options while retaining its bounded
  // connection cache. No handle or response buffer is shared across requests.
  thread_local std::unique_ptr<CURL,decltype(&curl_easy_cleanup)> session(curl_easy_init(),curl_easy_cleanup);
  if(!session)throw std::runtime_error("curl handle allocation failed");
  CURL *curl=session.get();
  const auto configure=[&](const std::string &url,CurlBuffer &buffer) {
    curl_easy_reset(curl);
    curl_easy_setopt(curl,CURLOPT_URL,url.c_str());
    curl_easy_setopt(curl,CURLOPT_POST,1L);
    curl_easy_setopt(curl,CURLOPT_POSTFIELDS,"");
    curl_easy_setopt(curl,CURLOPT_WRITEFUNCTION,curl_write);
    curl_easy_setopt(curl,CURLOPT_WRITEDATA,&buffer);
    curl_easy_setopt(curl,CURLOPT_CONNECTTIMEOUT_MS,2000L);
    const auto remaining=std::chrono::duration_cast<std::chrono::milliseconds>(
        publication_deadline-std::chrono::steady_clock::now()).count();
    if(remaining<=0)throw std::runtime_error("IPFS publication budget exhausted");
    curl_easy_setopt(curl,CURLOPT_TIMEOUT_MS,std::min<long>(15000L,remaining));
    curl_easy_setopt(curl,CURLOPT_NOSIGNAL,1L);
    curl_easy_setopt(curl,CURLOPT_NOPROXY,"*");
    curl_easy_setopt(curl,CURLOPT_FOLLOWLOCATION,0L);
    curl_easy_setopt(curl,CURLOPT_MAXCONNECTS,2L);
  };
  const std::string origin="http://127.0.0.1:"+port;
  CurlBuffer response;response.limit=16384;
  const auto url=origin+"/api/v0/add?pin=true&quieter=true";
  configure(url,response);
  std::unique_ptr<curl_mime,decltype(&curl_mime_free)> mime(curl_mime_init(curl),curl_mime_free);
  if(!mime)throw std::runtime_error("IPFS upload allocation failed");
  auto *mime_part=curl_mime_addpart(mime.get());
  if(!mime_part || curl_mime_name(mime_part,"file")!=CURLE_OK ||
     curl_mime_filename(mime_part,"answer.bin")!=CURLE_OK ||
     curl_mime_data(mime_part,reinterpret_cast<const char *>(body.data()),body.size())!=CURLE_OK)
    throw std::runtime_error("IPFS upload construction failed");
  curl_easy_setopt(curl,CURLOPT_MIMEPOST,mime.get());
  const auto rc=curl_easy_perform(curl);
  long status=0;curl_easy_getinfo(curl,CURLINFO_RESPONSE_CODE,&status);
  curl_easy_reset(curl); // Detach MIME and stack buffers before their destruction.
  mime.reset();
  if(rc!=CURLE_OK || status<200 || status>=300)throw std::runtime_error("IPFS add request failed");
  const auto key = response.bytes.find("\"Hash\"");
  if (key == std::string::npos) throw std::runtime_error("IPFS add response omitted CID");
  const auto colon = response.bytes.find(':', key); const auto quote = response.bytes.find('"', colon + 1);
  const auto end = response.bytes.find('"', quote + 1);
  if (quote == std::string::npos || end == std::string::npos) throw std::runtime_error("IPFS add CID malformed");
  const auto cid_text = response.bytes.substr(quote + 1, end - quote - 1);
  if(cid_text.size()!=46)throw std::runtime_error("IPFS CIDv0 length invalid");
  // Decode CIDv0 base58 with a bounded integer accumulator.
  static constexpr std::string_view alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  std::vector<std::uint8_t> decoded(1, 0);
  for (const char ch : cid_text) {
    const auto at = alphabet.find(ch); if (at == std::string_view::npos) throw std::runtime_error("IPFS returned invalid CIDv0");
    unsigned carry = static_cast<unsigned>(at);
    for (auto &byte : decoded) { carry += static_cast<unsigned>(byte) * 58U; byte = static_cast<std::uint8_t>(carry); carry >>= 8U; }
    while (carry) { decoded.push_back(static_cast<std::uint8_t>(carry)); carry >>= 8U; }
  }
  // Only a leading base58 '1' encodes a zero byte; internal '1' digits do not.
  const auto first_nonzero = cid_text.find_first_not_of('1');
  const auto leading_zeroes = first_nonzero == std::string::npos ? cid_text.size() : first_nonzero;
  std::vector<std::uint8_t> multihash(leading_zeroes, 0);
  for (auto it = decoded.rbegin(); it != decoded.rend(); ++it) multihash.push_back(*it);
  if (multihash.size() != 34 || multihash[0] != 0x12 || multihash[1] != 0x20)
    throw std::runtime_error("IPFS returned a non-sha256 CIDv0");
  std::array<std::uint8_t, 34> cid{}; std::copy(multihash.begin(), multihash.end(), cid.begin());
  const auto read_url=origin+"/api/v0/cat?arg="+cid_text;
  CurlBuffer readback;readback.limit=body.size();
  configure(read_url,readback);
  const auto read_rc=curl_easy_perform(curl);status=0;
  curl_easy_getinfo(curl,CURLINFO_RESPONSE_CODE,&status);curl_easy_reset(curl);
  if(read_rc!=CURLE_OK || status<200 || status>=300 || readback.bytes.size()!=body.size() ||
     !std::equal(body.begin(),body.end(),reinterpret_cast<const std::uint8_t *>(readback.bytes.data())))
    throw std::runtime_error("IPFS readback did not match published response bytes");
  // A CIDv0 hashes its DAG-PB root, not the raw file. Authenticate that actual
  // root block as well as the independently read-back file bytes.
  const auto block_url=origin+"/api/v0/block/get?arg="+cid_text;
  CurlBuffer root_block;
  configure(block_url,root_block);
  const auto block_rc=curl_easy_perform(curl);status=0;
  curl_easy_getinfo(curl,CURLINFO_RESPONSE_CODE,&status);curl_easy_reset(curl);
  if(block_rc!=CURLE_OK || status<200 || status>=300 || root_block.bytes.empty() ||
     sha256_multihash(std::span<const std::uint8_t>(
       reinterpret_cast<const std::uint8_t *>(root_block.bytes.data()),root_block.bytes.size()))!=cid)
    throw std::runtime_error("IPFS root block digest does not match CID");
  return cid;
}

struct AiResponseTransport::Impl {
  std::shared_ptr<grpc::Channel> channel;
  explicit Impl(std::string_view endpoint) {
    const auto [target,tls]=endpoint_target(endpoint);
    channel=grpc::CreateChannel(target,tls?grpc::SslCredentials(grpc::SslCredentialsOptions{}):grpc::InsecureChannelCredentials());
  }
};
AiResponseTransport::AiResponseTransport(std::string_view endpoint):impl_(std::make_unique<Impl>(endpoint)){}
AiResponseTransport::~AiResponseTransport()=default;
AiResponseEffects::SubmitResult submit_ai_response_transaction(std::string_view endpoint,
    const protowire::RpcTransaction &transaction,std::string_view expected_txid) {
  return AiResponseTransport(endpoint).submit(transaction,expected_txid);
}
AiResponseEffects::SubmitResult AiResponseTransport::submit(
    const protowire::RpcTransaction &transaction,std::string_view expected_txid) {
  const auto &channel=impl_->channel;
  const auto deadline = std::chrono::system_clock::now() + std::chrono::seconds(8);
  if (!channel->WaitForConnected(deadline)) return {AiResponseEffects::SubmitResult::State::Unknown, "connect timeout"};
  auto stub = protowire::RPC::NewStub(channel); grpc::ClientContext context; context.set_deadline(deadline);
  auto stream = stub->MessageStream(&context);
  if (!stream) return {AiResponseEffects::SubmitResult::State::Unknown, "stream creation failed"};
  protowire::KaspadRequest request; request.set_id(1); request.mutable_submittransactionrequest()->mutable_transaction()->CopyFrom(transaction);
  if (!stream->Write(request) || !stream->WritesDone()) { context.TryCancel(); return {AiResponseEffects::SubmitResult::State::Unknown, "write outcome unknown"}; }
  protowire::KaspadResponse response;
  if (!stream->Read(&response) || response.id() != request.id() || !response.has_submittransactionresponse()) {
    const auto status = stream->Finish();
    return {AiResponseEffects::SubmitResult::State::Unknown,
      status.error_message().empty() ? "response unavailable" : status.error_message()};
  }
  const auto status = stream->Finish();
  if (!status.ok()) return {AiResponseEffects::SubmitResult::State::Unknown, status.error_message()};
  const auto &result = response.submittransactionresponse();
  if (result.has_error()) return {AiResponseEffects::SubmitResult::State::Rejected, result.error().message()};
  if (result.transactionid().empty() || result.transactionid() != expected_txid)
    return {AiResponseEffects::SubmitResult::State::Unknown, "node response transaction ID mismatch or absent"};
  return {AiResponseEffects::SubmitResult::State::Acknowledged, "mempool acknowledged; chain inclusion not implied"};
}

AiResponseEffects::SubmitResult AiResponseTransport::submit_h18_audit(
    const PreparedH18DecisionAudit &audit, network::SubmissionLedger &ledger, bool authorized) {
  using Outcome = AiResponseEffects::SubmitResult::State;
  using State = network::SubmissionLedger::State;
  const auto id = consensus_transaction_id(audit.transaction_);
  if (!id || encode_hex(*id) != audit.transaction_id_)
    return {Outcome::Unknown, "H18 audit transaction identity unavailable"};
  if (const auto previous = ledger.lookup(*id)) {
    if (*previous == State::Acknowledged || *previous == State::ChainObserved)
      return {Outcome::Acknowledged, "H18 audit already acknowledged"};
    if (*previous == State::Rejected)
      return {Outcome::Rejected, "H18 audit previously rejected"};
    if (known(audit.transaction_id_) && ledger.observe(*id, State::Acknowledged, *id))
      return {Outcome::Acknowledged, "H18 audit reconciled in the mempool"};
    return {Outcome::Unknown, "H18 audit has an unresolved durable intent"};
  }
  if (!authorized) return {Outcome::Unknown, "H18 audit submission is disabled"};

  const auto query_duty = [&] {
    const auto deadline = std::chrono::system_clock::now() + std::chrono::seconds(3);
    const auto &channel = impl_->channel;
    if (!channel->WaitForConnected(deadline)) return false;
    auto stub = protowire::RPC::NewStub(channel);
    grpc::ClientContext rpc;
    rpc.set_deadline(deadline);
    auto stream = stub->MessageStream(&rpc);
    if (!stream) return false;

    const auto response_id = encode_hex(audit.context_.response_id);
    const auto escrow = encode_hex(audit.context_.escrow);
    protowire::KaspadRequest request;
    request.set_id(1);
    auto *query = request.mutable_getawaitedopeningsrequest();
    query->add_responsetxids(response_id);
    query->set_escrowpubkey(escrow);
    protowire::KaspadResponse reply;
    if (!stream->Write(request) || !stream->WritesDone() || !stream->Read(&reply)) {
      rpc.TryCancel();
      (void)stream->Finish();
      return false;
    }
    if (!stream->Finish().ok() || reply.id() != request.id() || !reply.has_getawaitedopeningsresponse())
      return false;
    const auto &duties = reply.getawaitedopeningsresponse();
    if (duties.has_error() || duties.openings_size() != 1) return false;
    const auto &duty = duties.openings(0);
    const auto piece = static_cast<unsigned>(audit.piece_);
    if (audit.piece_ == H18AuditPiece::Attention &&
        !std::equal(duty.attentionpath().begin(), duty.attentionpath().end(),
                    audit.attention_path_.begin(), audit.attention_path_.end()))
      return false;
    constexpr unsigned h18_tier0_pieces = 31;
    return duty.responsetxid() == response_id && duty.escrowpubkey() == escrow &&
        duty.seed() == encode_hex(audit.context_.draw_seed) &&
        duty.accepteddaa() == audit.context_.accepted_daa &&
        duties.virtualdaascore() >= duty.accepteddaa() &&
        duties.virtualdaascore() <= duty.deadlinedaa() &&
        (duty.pieces() & piece) != 0 && (duty.pieces() & ~h18_tier0_pieces) == 0;
  };
  if (!query_duty()) return {Outcome::Unknown, "H18 decision audit is not currently awaited"};
  const auto payload = decode_hex(audit.transaction_.payload());
  if (!payload || !ledger.reserve(*id, consensus::blake3_hash(*payload)) ||
      !ledger.observe(*id, State::Sent))
    return {Outcome::Unknown, "H18 decision audit reservation unavailable"};
  const auto result = submit(audit.transaction_, audit.transaction_id_);
  const auto state = result.state == Outcome::Acknowledged ? State::Acknowledged
      : result.state == Outcome::Rejected ? State::Rejected : State::Unknown;
  if (!ledger.observe(*id, state, *id))
    return {Outcome::Unknown, "H18 decision audit receipt could not be recorded"};
  return result;
}

bool ai_response_transaction_known(std::string_view endpoint,std::string_view txid) {
  return AiResponseTransport(endpoint).known(txid);
}
AiRequestAdmission AiResponseTransport::request_admission(std::string_view id,
    std::string_view escrow,std::string_view identity) {
  using State=AiRequestAdmission::State;
  const auto valid=[](std::string_view x){return x.size()==64 && x.find_first_not_of("0123456789abcdef")==std::string_view::npos;};
  if(!valid(id)||!valid(escrow)||!valid(identity))return {};
  try {
    const auto deadline=std::chrono::system_clock::now()+std::chrono::seconds(3);
    if(!impl_->channel->WaitForConnected(deadline))return {};
    auto stub=protowire::RPC::NewStub(impl_->channel);grpc::ClientContext context;context.set_deadline(deadline);
    auto stream=stub->MessageStream(&context);if(!stream)return {};
    auto close=[&](int*){stream->WritesDone();context.TryCancel();(void)stream->Finish();};
    int marker{};std::unique_ptr<int,decltype(close)> cleanup(&marker,close);
    protowire::KaspadRequest request;request.set_id(1);
    request.mutable_getawaitedopeningsrequest()->set_escrowpubkey(std::string(escrow));
    request.mutable_getawaitedopeningsrequest()->add_requesthashes(std::string(id));
    protowire::KaspadResponse reply;
    if(!stream->Write(request)||!stream->Read(&reply)||reply.id()!=1||!reply.has_getawaitedopeningsresponse())return {};
    const auto &response=reply.getawaitedopeningsresponse();
    if(response.has_error()||!response.requestschecked()||response.virtualdaascore()==0 ||
        response.awaitedrequests_size()>1 || response.closedrequests_size()>1)return {};
    AiRequestAdmission result{State::NotYetKnown,response.virtualdaascore(),0};
    if(response.awaitedrequests_size()) {
      const auto &row=response.awaitedrequests(0);
      if(row.requesthash()!=id || response.closedrequests_size())return {};
      return {State::Awaiting,result.virtual_daa,row.windowenddaa()};
    }
    if(response.closedrequests_size()) {
      if(response.closedrequests(0)!=id)return {};
      return {State::Closed,result.virtual_daa,0};
    }
    // Absence alone is not closure: DAG discovery can precede ledger admission.
    // An identity/request-specific canonical missed-duty receipt is conclusive.
    request.Clear();request.set_id(2);request.mutable_getservicestrikesrequest();reply.Clear();
    if(!stream->Write(request)||!stream->Read(&reply)||reply.id()!=2||!reply.has_getservicestrikesresponse())return {};
    const auto &strikes=reply.getservicestrikesresponse();
    if(strikes.has_error()||strikes.pendingburns_size()>100000)return {};
    result.virtual_daa=std::max(result.virtual_daa,strikes.virtualdaascore());
    for(const auto &burn:strikes.pendingburns()) {
      if(burn.miner()==identity && burn.requesthash()==id && burn.missdaascore()>0 &&
          result.virtual_daa>=burn.missdaascore())return {State::Closed,result.virtual_daa,0};
    }
    return result;
  } catch(...) {return {};}
}

bool AiResponseTransport::known(std::string_view txid) {
  if (txid.size()!=64 || !decode_hex(txid))return false;
  const auto &channel=impl_->channel;
  const auto deadline = std::chrono::system_clock::now() + std::chrono::seconds(5);
  if (!channel->WaitForConnected(deadline)) return false;
  auto stub = protowire::RPC::NewStub(channel);
  grpc::ClientContext context;
  context.set_deadline(deadline);
  auto stream = stub->MessageStream(&context);
  if (!stream) return false;
  protowire::KaspadRequest request;
  request.set_id(1);
  request.mutable_getmempoolentryrequest()->set_txid(std::string(txid));
  request.mutable_getmempoolentryrequest()->set_includeorphanpool(true);
  request.mutable_getmempoolentryrequest()->set_filtertransactionpool(false);
  if (!stream->Write(request) || !stream->WritesDone()) { context.TryCancel(); return false; }
  protowire::KaspadResponse response;
  if (!stream->Read(&response) || response.id() != request.id() || !response.has_getmempoolentryresponse()) {
    context.TryCancel(); (void)stream->Finish(); return false;
  }
  const auto status = stream->Finish();
  if (!status.ok()) return false;
  const auto &result = response.getmempoolentryresponse();
  if (result.has_error() || !result.has_entry() || !result.entry().has_transaction()) return false;
  try { return official_txid(result.entry().transaction()) == txid; }
  catch (...) { return false; }
}

} // namespace keryx::nexus::ai

extern "C" int nexus_ai_response_trace(const std::uint8_t*,std::size_t,std::uint8_t*);
namespace keryx::nexus::ai {
extern "C" int nexus_ai_response_trace_v2(const std::uint8_t*,std::size_t,std::uint8_t*,std::size_t,std::size_t*);
std::optional<ResponseTraceCommitmentV2> stock_response_trace_v2(std::span<const std::uint8_t> payload) {
  std::array<std::uint8_t,73> wire{};std::size_t length=0;
  if(nexus_ai_response_trace_v2(payload.data(),payload.size(),wire.data(),wire.size(),&length)!=0 ||
      (length!=41 && length!=73))return std::nullopt;
  ResponseTraceCommitmentV2 result;auto &trace=result.trace;
  std::copy_n(wire.begin(),32,trace.root.begin());
  for(unsigned i=0;i<4;++i){trace.prompt_positions|=std::uint32_t(wire[32+i])<<(8*i);trace.total_positions|=std::uint32_t(wire[36+i])<<(8*i);}
  trace.stage=wire[40];
  if(length==73){result.tokens_root.emplace();std::copy_n(wire.begin()+41,32,result.tokens_root->begin());}
  return result;
}
std::optional<ResponseTraceCommitment> stock_response_trace(std::span<const std::uint8_t> payload) {
  const auto full=stock_response_trace_v2(payload);if(!full)return std::nullopt;return full->trace;
}
}
extern "C" int nexus_ai_verify_trace_opening(const std::uint8_t*,std::size_t,const keryx::nexus::ai::TraceOpeningContext*);
extern "C" int nexus_ai_verify_trace_opening_prefix(const std::uint8_t*,std::size_t,
    const keryx::nexus::ai::TraceOpeningContext*,const keryx::nexus::ai::TracePrefixContext*);
namespace keryx::nexus::ai {
bool stock_verify_trace_opening(std::span<const std::uint8_t> payload,const TraceOpeningContext& context) {
  return nexus_ai_verify_trace_opening(payload.data(),payload.size(),&context)==0;
}
bool stock_verify_trace_opening_prefix(std::span<const std::uint8_t> payload,
    const TraceOpeningContext& context,const TracePrefixContext& prefix) {
  return nexus_ai_verify_trace_opening_prefix(payload.data(),payload.size(),&context,&prefix)==0;
}
}

extern "C" int nexus_ai_verify_trace_opening_chain(const std::uint8_t*,std::size_t,
  const keryx::nexus::ai::TraceOpeningContext*,const keryx::nexus::ai::TracePrefixContext*,
  const keryx::nexus::ai::TraceChainContext*);
namespace keryx::nexus::ai {
bool stock_verify_trace_opening_chain(std::span<const std::uint8_t> payload,
    const TraceOpeningContext& context,const TracePrefixContext& prefix,const TraceChainContext& chain) {
  return nexus_ai_verify_trace_opening_chain(payload.data(),payload.size(),&context,&prefix,&chain)==0;
}
}
