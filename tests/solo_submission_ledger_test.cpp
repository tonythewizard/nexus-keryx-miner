#include "keryx/nexus/grpc_header.hpp"
#include "keryx/nexus/live_job_queue.hpp"
#include "keryx/nexus/network/submit_block_client.hpp"
#include "keryx/nexus/submission_ledger.hpp"
#include "messages.grpc.pb.h"
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <future>
#include <grpcpp/grpcpp.h>
#include <iostream>
#include <map>
#include <mutex>
#include <thread>
using namespace keryx::nexus;
using namespace keryx::nexus::network;
void check(bool b, const char *s) {
  if (!b)
    throw std::runtime_error(s);
}
std::string hex(const consensus::Hash &h) {
  std::string s;
  for (auto c : h) {
    s += "0123456789abcdef"[c >> 4];
    s += "0123456789abcdef"[c & 15];
  }
  return s;
}
consensus::Hash block_id(const protowire::RpcBlock &b) {
  return consensus::block_hash_for_daa(
      consensus::header_from_rpc(b.header()), b.header().nonce(),
      static_cast<std::uint64_t>(b.header().timestamp()));
}
protowire::RpcBlock candidate(unsigned nonce) {
  protowire::RpcBlock b;
  auto *h = b.mutable_header();
  h->set_version(1);
  h->set_timestamp(1700000123);
  h->set_daascore(148950000);
  h->set_bits(0x207fffff);
  h->set_hashmerkleroot(std::string(64, 'a'));
  h->set_acceptedidmerkleroot(std::string(64, 'b'));
  h->set_utxocommitment(std::string(64, 'c'));
  h->set_pruningpoint(std::string(64, 'd'));
  h->set_bluework("01");
  h->set_pomtier(0);
  h->add_parents()->add_parenthashes(std::string(64, 'e'));
  h->set_nonce(nonce);
  b.set_pomproof("00");
  return b;
}
class Node final : public protowire::RPC::Service {
  std::mutex mutex_;
  std::map<std::string, protowire::RpcBlock> blocks_;

public:
  static constexpr int unexpected_payload = 5;
  static constexpr int hold_ack = 6;
  std::atomic_int mode{};
  std::atomic_uint submits{};
  std::atomic_bool hide_blocks{};
  std::atomic_bool release_ack{};
  grpc::Status MessageStream(
      grpc::ServerContext *context,
      grpc::ServerReaderWriter<protowire::KaspadResponse,
                               protowire::KaspadRequest> *stream) override {
    protowire::KaspadRequest q;
    while (stream->Read(&q)) {
      protowire::KaspadResponse r;
      r.set_id(q.id());
      if (q.has_submitblockrequest()) {
        const auto &b = q.submitblockrequest().block();
        {
          std::lock_guard l(mutex_);
          blocks_[hex(block_id(b))] = b;
        }
        ++submits;
        if (mode == 1)
          return grpc::Status(grpc::StatusCode::UNAVAILABLE,
                              "synthetic ACK loss");
        if (mode == 2)
          r.set_id(q.id() + 1);
        if (mode == unexpected_payload) {
          r.mutable_getinforesponse();
          if (!stream->Write(r)) break;
          continue;
        }
        if (mode == hold_ack) {
          while (!release_ack && !context->IsCancelled())
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
          if (context->IsCancelled()) break;
        }
        auto *reply = r.mutable_submitblockresponse();
        if (mode == 4)
          reply->mutable_error();
        if (mode == 3) {
          reply->set_rejectreason(
              protowire::SubmitBlockResponseMessage::BLOCK_INVALID);
          reply->mutable_error()->set_message("synthetic rejection");
        }
      } else if (q.has_getblockrequest()) {
        const auto &hash = q.getblockrequest().hash();
        auto *reply = r.mutable_getblockresponse();
        std::lock_guard l(mutex_);
        auto at = blocks_.find(hash);
        if (hide_blocks ||
            (at == blocks_.end() && hash != std::string(64, 'f')))
          reply->mutable_error()->set_message("not observed");
        else {
          auto *b = reply->mutable_block();
          if (at != blocks_.end())
            *b = at->second;
          else
            *b = candidate(0);
          b->mutable_verbosedata()->set_hash(hash);
          b->mutable_verbosedata()->set_ischainblock(true);
          b->mutable_verbosedata()->set_bluescore(
              hash == std::string(64, 'f') ? 110 : 100);
        }
      } else if (q.has_getblockdaginforequest())
        r.mutable_getblockdaginforesponse()->set_sink(std::string(64, 'f'));
      else
        return grpc::Status(grpc::StatusCode::UNIMPLEMENTED,
                            "synthetic RPC only");
      if (!stream->Write(r))
        break;
    }
    return grpc::Status::OK;
  }
};
int main(int argc, char **argv) {
  try {
    check(argc == 2, "usage: solo-submission-ledger-test persistent-root");
    auto root = std::filesystem::absolute(argv[1]);
    check(!root.string().starts_with("/tmp/"), "persistent root required");
    root /= std::to_string(
        std::chrono::steady_clock::now().time_since_epoch().count());
    std::filesystem::create_directories(root);
    auto path = root / "solo.journal";
    Node node;
    grpc::ServerBuilder builder;
    int port = 0;
    builder.AddListeningPort("127.0.0.1:0", grpc::InsecureServerCredentials(),
                             &port);
    builder.RegisterService(&node);
    auto server = builder.BuildAndStart();
    check(bool(server), "mock node start failed");
    const auto endpoint = "grpc://127.0.0.1:" + std::to_string(port);
    for (int mode = 0; mode <= Node::unexpected_payload; ++mode) {
      node.mode = mode;
      const auto b = candidate(static_cast<unsigned>(mode + 7));
      const auto id = block_id(b);
      VerifiedSubmission verified{"synthetic", 1,    b.header().nonce(),
                                  true,        true, true,
                                  true,        true, true,
                                  true,        true};
      const auto before = node.submits.load();
      {
        SubmitBlockClient client(endpoint, path);
        auto result = client.submit(b, verified, true);
        check(result.timing.journal_intent_ms.has_value() &&
                  result.timing.journal_sent_ms.has_value(),
              "durability latency spans missing");
        if (mode == 0 || mode == 3 || mode == 4)
          check(result.timing.journal_receipt_ms.has_value(),
                "correlated receipt durability latency missing");
        const auto expected = mode == 0 ? SubmissionState::RpcAcknowledged
                              : (mode == 3 || mode == 4)
                                  ? SubmissionState::RpcRejected
                                  : SubmissionState::UnknownOutcome;
        check(result.state == expected, "transport receipt misclassified");
        const auto error = mode == 1 ? "read_failed" : mode == 2 ? "request_id_mismatch" :
                           mode == Node::unexpected_payload ? "unexpected_payload" : "";
        check(result.transport_error == error, "ambiguous ACK cause lost");
        check(std::count(result.transitions.begin(), result.transitions.end(),
                         SubmissionState::SubmitSent) == 1, "completed Write is missing");
      }
      check(node.submits == before + 1, "unexpected first wire count");
      {
        SubmissionLedger ledger(path);
        const auto expected = mode == 0 ? SubmissionLedger::State::Acknowledged
                              : (mode == 3 || mode == 4)
                                  ? SubmissionLedger::State::Rejected
                                  : SubmissionLedger::State::Unknown;
        check(ledger.lookup(id) == expected, "transport state not durable");
      }
      {
        SubmitBlockClient restarted(endpoint, path);
        verified.job_id = "different-session-job";
        const auto result = restarted.submit(b, verified, true);
        check(result.state == SubmissionState::UnknownOutcome,
              "restart fabricated a new transport ACK");
        check(node.submits == before + 1, "restart duplicated SubmitBlock");
        if (mode == 1) {
          node.hide_blocks = true;
          auto missing =
              restarted.observe_chain(result, std::chrono::seconds(1),
                                      std::chrono::milliseconds(10), 6);
          check(missing.state == SubmissionState::UnknownOutcome,
                "absence fabricated success");
          node.hide_blocks = false;
        }
        // A canonical read can resolve chain presence, without inventing a lost
        // ACK.
        const auto observed = restarted.observe_chain(
            result, std::chrono::seconds(1), std::chrono::milliseconds(10), 6);
        check(observed.state == SubmissionState::ChainConfirmed,
              "read-only chain reconciliation failed");
        check(std::find(observed.transitions.begin(),
                        observed.transitions.end(),
                        SubmissionState::RpcAcknowledged) ==
                  observed.transitions.end(),
              "chain observation fabricated RPC ACK history");
      }
      {
        SubmissionLedger ledger(path);
        check(ledger.lookup(id) == SubmissionLedger::State::ChainObserved,
              "chain evidence not persisted distinctly");
      }
    }
    {
      using namespace std::chrono_literals;
      LiveJobQueue jobs;
      TemplateFields fields;
      fields.network = "mainnet";
      fields.node_synced = true;
      fields.block_wire = {1};
      fields.response_wire = {2};
      check(jobs.publish(fields) == LiveJobQueue::PublishResult::Published, "fixture publish failed");
      const auto first = jobs.wait_pop();
      const auto stale = [&, generation = first->generation] {
        return !jobs.submission_allowed(generation);
      };
      SubmitBlockClient client(endpoint, root / "refresh.journal");
      const auto verified_for = [](const protowire::RpcBlock &block) {
        return VerifiedSubmission{"refresh-fixture", 1, block.header().nonce(),
                                  true, true, true, true, true, true, true, true};
      };
      check(jobs.begin_refresh(), "fixture did not open refresh");
      const auto before = node.submits.load();
      const auto blocked = candidate(60);
      const auto skipped = client.submit(blocked, verified_for(blocked), true, 2s, {}, stale);
      check(skipped.transitions.empty() && node.submits == before, "pre-Write refresh crossed the wire");
      check(jobs.publish(fields) == LiveJobQueue::PublishResult::Duplicate, "fixture refresh not resolved");
      node.mode = Node::hold_ack;
      const auto await_wire = [&](unsigned expected) {
        const auto until = std::chrono::steady_clock::now() + 1s;
        while (node.submits < expected && std::chrono::steady_clock::now() < until)
          std::this_thread::sleep_for(1ms);
        check(node.submits == expected, "mock did not receive exactly one Write");
      };
      const auto fresh = candidate(61);
      auto reply = std::async(std::launch::async, [&] {
        return client.submit(fresh, verified_for(fresh), true, 2s, {}, stale);
      });
      await_wire(before + 1);
      check(jobs.begin_refresh(), "fixture did not open post-Write refresh");
      check(reply.wait_for(35ms) == std::future_status::timeout, "refresh cancelled Read");
      fields.block_wire = {3};
      check(jobs.publish(fields) == LiveJobQueue::PublishResult::Published, "fixture did not replace job");
      check(!first->lease.valid(), "fixture did not invalidate the sent job");
      check(reply.wait_for(35ms) == std::future_status::timeout, "new generation cancelled Read");
      node.release_ack = true;
      check(reply.get().state == SubmissionState::RpcAcknowledged, "post-refresh ACK lost");

      enum class Interrupt { Ai, Stop, Deadline };
      for (const auto interrupt : {Interrupt::Ai, Interrupt::Stop, Interrupt::Deadline}) {
        node.release_ack = false;
        std::atomic_bool ai_pending{}, stopping{};
        const auto block = candidate(62 + static_cast<unsigned>(interrupt));
        const auto next = node.submits.load() + 1;
        auto cancelled = std::async(std::launch::async, [&] {
          return client.submit(block, verified_for(block), true, 1s,
                               [&] { return ai_pending.load() || stopping.load(); });
        });
        await_wire(next);
        if (interrupt == Interrupt::Ai) ai_pending = true;
        if (interrupt == Interrupt::Stop) stopping = true;
        const auto result = cancelled.get();
        const bool timeout = interrupt == Interrupt::Deadline;
        check(result.state == (timeout ? SubmissionState::UnknownAfterTimeout : SubmissionState::UnknownOutcome) &&
              result.transport_error == (timeout ? "deadline_exceeded" : "read_cancelled"),
              "ACK interruption reason lost");
        check(std::count(result.transitions.begin(), result.transitions.end(), SubmissionState::SubmitSent) == 1 &&
              node.submits == next, "interrupted ACK lost completed Write or repeated it");
      }
      node.mode = 0;
      const auto replacement = candidate(65);
      const auto result = client.submit(replacement, verified_for(replacement), true);
      check(result.state == SubmissionState::RpcAcknowledged && result.timing.channel_reused &&
            !result.timing.stream_reused, "new candidate failed to reconnect after cancelled ACK");
    }
    {
      SubmitBlockClient client(endpoint, root / "gates.journal");
      auto b = candidate(50);
      VerifiedSubmission verified{"gate", 1,    50,   true, true, true,
                                  true,   true, true, true, true};
      const auto before = node.submits.load();
      bool failed = false;
      try {
        client.submit(b, verified, false);
      } catch (const std::exception &) {
        failed = true;
      }
      check(failed && node.submits == before,
            "disabled submission crossed wire");
      verified.pom_verified = false;
      failed = false;
      try {
        client.submit(b, verified, true);
      } catch (const std::exception &) {
        failed = true;
      }
      check(failed && node.submits == before, "unverified proof crossed wire");
    }
    auto broken = root / "broken.journal";
    {
      SubmitBlockClient client(endpoint, broken);
      {
        std::ofstream f(broken, std::ios::app | std::ios::binary);
        f.put('x');
      }
      auto b = candidate(51);
      VerifiedSubmission v{"disk", 1,    51,   true, true, true,
                           true,   true, true, true, true};
      auto before = node.submits.load();
      bool failed = false;
      try {
        client.submit(b, v, true);
      } catch (const std::exception &) {
        failed = true;
      }
      check(failed && node.submits == before,
            "corrupt ledger authorized SubmitBlock");
    }
    server->Shutdown();
    std::cout << "SOLO_SUBMISSION_LEDGER=PASS restart_no_resend=true "
                 "ack_loss_unknown=true wrong_rpc_id_unknown=true "
                 "empty_rpc_error_rejected=true "
                 "chain_observed_not_ack=true durable_receipts=true "
                 "disk_failure_no_send=true proof=synthetic_transport_only\n";
  } catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
  }
}
