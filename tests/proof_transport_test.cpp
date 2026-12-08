#include "keryx/nexus/chain_notice.hpp"
#include "keryx/nexus/proof_artifact_buffers.hpp"
#include "keryx/nexus/rust_proof_verifier.hpp"
#include <atomic>
#include <fstream>
#include <iostream>
#include <iterator>
#include <cstring>
#ifdef NEXUS_TEST_HAS_AI_SIGNER
#include "keryx/nexus/ai_response_service.hpp"
#include "keryx/nexus/submission_ledger.hpp"
#include "messages.grpc.pb.h"
#include <grpcpp/grpcpp.h>
#endif
using namespace keryx::nexus;
std::vector<std::uint8_t> read(const char *p){std::ifstream f(p,std::ios::binary);if(!f)throw std::runtime_error("missing fixture");return {std::istreambuf_iterator<char>(f),{}};}
void require(bool ok,const char* message){if(!ok)throw std::runtime_error(message);}
#ifdef NEXUS_TEST_HAS_AI_SIGNER
std::string hash_text(const consensus::Hash &hash) {
  constexpr char digits[] = "0123456789abcdef";
  std::string result;
  result.reserve(hash.size() * 2);
  for (const auto byte : hash) {
    result.push_back(digits[byte >> 4]);
    result.push_back(digits[byte & 15]);
  }
  return result;
}

class AuditSubmitMock final : public protowire::RPC::Service {
public:
  AuditSubmitMock(const ai::PreparedH18DecisionAudit &expected, const ai::H18DecisionAuditContext &duty)
      : expected_(expected), duty_(duty) {}
  std::atomic_uint sent{};
  std::atomic_bool owed{false}, known{false}, wrong_seed{false}, expired{false};

  grpc::Status MessageStream(
      grpc::ServerContext *, grpc::ServerReaderWriter<protowire::KaspadResponse, protowire::KaspadRequest> *stream) override {
    protowire::KaspadRequest request;
    if (!stream->Read(&request))
      return {grpc::StatusCode::INVALID_ARGUMENT, "missing audit request"};
    protowire::KaspadResponse response;
    response.set_id(request.id());
    if (request.has_getawaitedopeningsrequest()) {
      const auto &query = request.getawaitedopeningsrequest();
      if (query.responsetxids_size() != 1 || query.responsetxids(0) != hash_text(duty_.response_id) ||
          query.escrowpubkey() != hash_text(duty_.escrow))
        return {grpc::StatusCode::INVALID_ARGUMENT, "unexpected duty query"};
      auto *duties = response.mutable_getawaitedopeningsresponse();
      duties->set_virtualdaascore(duty_.accepted_daa + 100);
      auto *row = duties->add_openings();
      row->set_responsetxid(query.responsetxids(0));
      row->set_escrowpubkey(query.escrowpubkey());
      row->set_seed(wrong_seed ? std::string(64, '0') : hash_text(duty_.draw_seed));
      row->set_accepteddaa(duty_.accepted_daa);
      row->set_deadlinedaa(duty_.accepted_daa + (expired ? 99 : 500));
      row->set_pieces(owed ? 31 : 15);
    } else if (request.has_getmempoolentryrequest()) {
      if (request.getmempoolentryrequest().txid() != expected_.transaction_id())
        return {grpc::StatusCode::INVALID_ARGUMENT, "unexpected reconciliation identity"};
      auto *mempool = response.mutable_getmempoolentryresponse();
      if (known) mempool->mutable_entry()->mutable_transaction()->CopyFrom(expected_.transaction());
    } else if (request.has_submittransactionrequest() &&
               request.submittransactionrequest().transaction().SerializeAsString() ==
                   expected_.transaction().SerializeAsString()) {
      ++sent;
      response.mutable_submittransactionresponse()->set_transactionid(std::string(64, '0'));
    } else {
      return {grpc::StatusCode::INVALID_ARGUMENT, "unexpected audit transaction"};
    }
    return stream->Write(response) ? grpc::Status::OK
                                   : grpc::Status(grpc::StatusCode::UNAVAILABLE, "mock write failed");
  }
private:
  const ai::PreparedH18DecisionAudit &expected_;
  const ai::H18DecisionAuditContext &duty_;
};
#endif
int main(int argc,char**argv) {
 try {
  ChainNoticeFilter notices;using R=ChainNoticeFilter::Result;
  require(notices.observe("a",true)==R::ChainChanged,"real change must invalidate");
  require(notices.observe("a",true)==R::Duplicate,"exact duplicate");
  require(notices.observe("b",true)==R::ChainChanged,"second reorg");
  require(notices.observe("a",true)==R::ChainChanged,"reverted branch cannot be suppressed");
  require(notices.observe("",false)==R::RefreshOnly,"empty notification must refresh");
  notices.clear();require(notices.observe("",false)==R::RefreshOnly,"new stream or intervening notification resets deduplication");
  ProofArtifactContext synthetic{};synthetic.seed=0x8877665544332211ULL;synthetic.generation=1;
  consensus::Walk synthetic_walk;synthetic_walk.states.resize(257);synthetic_walk.offsets.resize(256);
  for(unsigned i=0;i<257;++i)for(unsigned j=0;j<1024;++j)synthetic_walk.states[i][j]=(i+j)&255;
  for(unsigned i=0;i<256;++i)synthetic_walk.offsets[i]=0x0102030405060708ULL+i;
  auto encoded=encode_proof_artifacts(synthetic,synthetic_walk,17);
  require(encoded.context_prefix.size()==225 && encoded.trace.size()==265244,"bounded artifact sizes");
  require(encoded.context_prefix[4]==0x11 && encoded.context_prefix[11]==0x88 && encoded.context_prefix[221]==17,"context little endian");
  require(encoded.trace[28+1024+2]==3 && encoded.trace[28+257*1024]==8,"trace states and offsets");
  bool rejected=false;synthetic_walk.states.pop_back();try{encode_proof_artifacts(synthetic,synthetic_walk,17);}catch(...){rejected=true;}
  require(rejected,"invalid dimensions must be rejected");
  if(argc==1){std::cout<<"PROOF_ARTIFACT_BUFFERS=PASS CHAIN_NOTICES=PASS\n";return 0;}
  if (argc == 4 && std::string_view(argv[2]) == "--kev-manifest") {
    RustProofVerifier verifier(argv[1]);
    auto manifest = read(argv[3]);
    const auto plan = verifier.kev_manifest_plan(manifest);
    require(plan.size() == 800 && std::string_view(reinterpret_cast<const char *>(plan.data()), 4) == "NXKM",
            "invalid authenticated Kev model layout");
    manifest.back() ^= 1;
    bool refused = false;
    try { (void)verifier.kev_manifest_plan(manifest); }
    catch (const std::exception &) { refused = true; }
    require(refused, "mutated Kev manifest accepted");
    manifest.back() ^= 1;
    require(verifier.kev_manifest_plan(manifest) == plan, "Kev manifest transport did not recover");
    std::cout << "H18_KEV_MANIFEST_TRANSPORT=PASS submission=false\n";
    return 0;
  }
  if (argc == 3 || (argc == 5 && std::string_view(argv[3]) == "--mock-rpc")) {
    RustProofVerifier verifier(argv[1]);
    auto capture = read(argv[2]);
#ifdef NEXUS_TEST_HAS_AI_SIGNER
    // Re-sign the oracle fixture with the in-process bridge, using its synthetic fixture key.
    constexpr std::size_t envelope = 212;
    require(capture.size() > envelope + 66 + 96, "signed decision fixture is truncated");
    require(capture[envelope] == 4 && capture[envelope + 65] == 9, "wrong decision fixture version");
    std::vector<std::uint8_t> body{capture[envelope + 65]};
    body.insert(body.end(), capture.begin() + envelope + 1, capture.begin() + envelope + 33);
    body.insert(body.end(), capture.begin() + envelope + 66, capture.end() - 96);
    consensus::Hash secret{};
    secret.fill(11);
    const auto word = [&](std::size_t offset, std::size_t count) {
      std::uint64_t value = 0;
      for (std::size_t i = 0; i < count; ++i) value |= std::uint64_t(capture[offset + i]) << (8 * i);
      return value;
    };
    const auto hash = [&](std::size_t offset) {
      consensus::Hash result{};
      std::copy_n(capture.data() + offset, result.size(), result.data());
      return result;
    };
    ai::H18DecisionAuditContext context;
    context.accepted_daa = word(4, 8);
    context.response_id = hash(12);
    context.draw_seed = hash(44);
    context.commitment.trace.root = hash(76);
    context.commitment.tokens_root = hash(108);
    context.commitment.trace.prompt_positions = static_cast<std::uint32_t>(word(140, 4));
    context.commitment.trace.total_positions = static_cast<std::uint32_t>(word(144, 4));
    context.commitment.trace.stage = 2;
    context.seed_block = hash(148);
    context.escrow = hash(180);
    const auto audit = ai::prepare_h18_decision_audit(context, body, secret, verifier);
    const auto expected_txid_path = std::filesystem::path(argv[2]).parent_path() / "kev-signed-replay.txid";
    const auto expected_txid = read(expected_txid_path.string().c_str());
    require(audit.transaction_id() == std::string(expected_txid.begin(), expected_txid.end()),
            "audit transaction ID differs from the official transaction");
    auto stale_context = context;
    stale_context.seed_block[0] ^= 1;
    bool stale_refused = false;
    try { (void)ai::prepare_h18_decision_audit(stale_context, body, secret, verifier); }
    catch (const std::exception &) { stale_refused = true; }
    require(stale_refused, "stale seed produced an audit transaction");
    if (argc == 5) {
      using Outcome = ai::AiResponseEffects::SubmitResult::State;
      using Ledger = network::SubmissionLedger;
      AuditSubmitMock mock(audit, context);
      grpc::ServerBuilder builder;
      int port = 0;
      builder.AddListeningPort("127.0.0.1:0", grpc::InsecureServerCredentials(), &port);
      builder.RegisterService(&mock);
      auto server = builder.BuildAndStart();
      require(server && port > 0, "could not start loopback audit mock");
      const auto endpoint = "grpc://127.0.0.1:" + std::to_string(port);
      const auto ledger_path = std::filesystem::absolute(argv[4]);
      const auto id = ai::consensus_transaction_id(audit.transaction());
      require(id.has_value(), "missing fixture transaction ID");
      {
        ai::AiResponseTransport transport(endpoint);
        Ledger ledger(ledger_path);
        require(transport.submit_h18_audit(audit, ledger, true).state == Outcome::Unknown &&
                mock.sent == 0 && !ledger.lookup(*id), "unowed audit was reserved or sent");
        mock.owed = true;
        mock.wrong_seed = true;
        require(transport.submit_h18_audit(audit, ledger, true).state == Outcome::Unknown &&
                mock.sent == 0 && !ledger.lookup(*id), "mismatched audit seed was reserved or sent");
        mock.wrong_seed = false;
        mock.expired = true;
        require(transport.submit_h18_audit(audit, ledger, true).state == Outcome::Unknown &&
                mock.sent == 0 && !ledger.lookup(*id), "expired audit was reserved or sent");
        mock.expired = false;
        require(transport.submit_h18_audit(audit, ledger, false).state == Outcome::Unknown &&
                mock.sent == 0 && !ledger.lookup(*id), "disabled audit was reserved or sent");
        require(transport.submit_h18_audit(audit, ledger, true).state == Outcome::Unknown &&
                mock.sent == 1 && ledger.lookup(*id) == Ledger::State::Unknown,
                "wrong ACK did not leave exactly one durable unresolved submission");
      }
      {
        ai::AiResponseTransport restarted(endpoint);
        Ledger reopened(ledger_path);
        require(restarted.submit_h18_audit(audit, reopened, true).state == Outcome::Unknown &&
                mock.sent == 1, "restart resent an unresolved audit");
        mock.known = true;
        require(restarted.submit_h18_audit(audit, reopened, true).state == Outcome::Acknowledged &&
                mock.sent == 1 && reopened.lookup(*id) == Ledger::State::Acknowledged,
                "restart failed to reconcile the original audit with the mempool");
      }
      server->Shutdown();
    }
#endif
    verifier.verify_signed_decision(capture);
    capture.back() ^= 1;
    bool refused = false;
    try { verifier.verify_signed_decision(capture); }
    catch (const std::exception &) { refused = true; }
    require(refused, "corrupted decision signature must close its transport");
    capture.back() ^= 1;
    verifier.verify_signed_decision(capture);
    std::cout << "H18_SIGNED_DECISION_TRANSPORT=PASS mock_rpc=" << (argc == 5 ? "true" : "false") << '\n';
    return 0;
  }
  if (argc == 2) {
    RustProofVerifier verifier(argv[1]);
    const std::vector<std::uint8_t> decision{
        'K','X','D','Q',1,0,1,0,0,0,'s',1,0,0,0,'q',1,1,0,'a',1,0,'d'};
    consensus::Hash first{}, second{};
    second.fill(255);
    const auto plan = verifier.render_decision(first,decision);
    require(plan.size()>128 && plan==verifier.render_decision(first,decision),
            "synthetic decision plan must be deterministic");
    require(plan!=verifier.render_decision(second,decision), "decision prefix must bind request ID");
    auto malformed=decision;
    malformed.pop_back();
    bool refused=false;
    try { (void)verifier.render_decision(first,malformed); }
    catch (const std::exception &) { refused=true; }
    require(refused, "malformed decision request must close its transport");
    require(plan==verifier.render_decision(first,decision), "transport must restart safely");
    std::cout<<"H18_DECISION_TRANSPORT=PASS synthetic_request=true gpu=false\n";
    return 0;
  }
  require(argc==5,"oracle context trace proof arguments required");
  auto c=read(argv[2]),t=read(argv[3]),p=read(argv[4]);
  require(c.size()==225+p.size() && t.size()==28+257*1024+256*8,"official artifact dimensions");
  std::size_t pos=4;
  auto le=[&](unsigned n){std::uint64_t x=0;for(unsigned i=0;i<n;++i)x|=std::uint64_t(c.at(pos++))<<(8*i);return x;};
  auto hash=[&]{consensus::Hash x{};std::copy_n(c.begin()+pos,32,x.begin());pos+=32;return x;};
  ProofArtifactContext a;a.seed=le(8);a.chunks=le(8);a.tier=le(1);a.root=hash();a.target=hash();a.pph=hash();a.timestamp=le(8);a.nonce=le(8);a.daa=le(8);a.generation=le(8);a.capture=hash();a.final=le(8);a.pow=hash();require(le(4)==p.size(),"wire dimensions");
  consensus::Walk walk;walk.states.resize(257);walk.offsets.resize(256);
  std::memcpy(walk.states.data(),t.data()+28,257*1024);
  for(unsigned i=0;i<256;++i){auto x=t.data()+28+257*1024+i*8;for(unsigned j=0;j<8;++j)walk.offsets[i]|=std::uint64_t(x[j])<<(8*j);}
  auto buffers=encode_proof_artifacts(a,walk,p.size());
  require(buffers.trace==t,"trace byte parity");require(std::equal(buffers.context_prefix.begin(),buffers.context_prefix.end(),c.begin()),"context byte parity");
  RustProofVerifier verifier(argv[1]);
  for(int i=0;i<8;++i){auto result=verifier.verify(buffers.context_prefix,buffers.trace,p);require(result.cpu_ms>=0,"CPU timing");}
  p[p.size()/2]^=1;bool failed=false;try{verifier.verify(buffers.context_prefix,buffers.trace,p);}catch(...){failed=true;}
  require(failed,"mutated proof must be rejected");failed=false;try{verifier.verify(buffers.context_prefix,buffers.trace,p);}catch(...){failed=true;}
  require(failed,"failed verifier cannot restart or retry");
  std::cout<<"PROOF_TRANSPORT=PASS byte_parity=true valid_frames=8 mutation_rejected=true failed_session_closed=true chain_notifications=PASS\n";
 }catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}
}
