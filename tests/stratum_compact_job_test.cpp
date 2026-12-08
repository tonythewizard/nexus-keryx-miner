#include "keryx/nexus/stratum_v4_client.hpp"
#include "keryx/nexus/json_integer_wire.hpp"
#include <google/protobuf/struct.pb.h>
#include <google/protobuf/util/json_util.h>
#include <array>
#include <future>
#include <iostream>
#include <random>
#include <stdexcept>
using namespace keryx::nexus;
using namespace keryx::nexus::stratum;
void check(bool value, const char *message) { if (!value) throw std::runtime_error(message); }
int main() {
 try {
  StratumClientConfig config; config.pool_url="stratum+tcp://127.0.0.1:1"; config.worker="synthetic";
  StratumV4Client client(config); client.enable_loopback_test_mode(true);
  check(client.connect_and_handshake_once(),"handshake fixture");
  auto frames=client.take_outbound_wire_log();check(frames.size()==2,"handshake frames");
  google::protobuf::Struct subscribe,authorize;
  check(google::protobuf::util::JsonStringToMessage(frames[0],&subscribe).ok(),"subscribe JSON");
  check(google::protobuf::util::JsonStringToMessage(frames[1],&authorize).ok(),"authorize JSON");
  auto sid=std::to_string(static_cast<unsigned>(subscribe.fields().at("id").number_value()));
  auto aid=std::to_string(static_cast<unsigned>(authorize.fields().at("id").number_value()));
  check(client.process_inbound_line("{\"id\":"+sid+",\"result\":[true,\"KaspaStratum/1.0.0\"]}"),"banner subscription");
  check(client.process_inbound_line("{\"method\":\"set_extranonce\",\"params\":[\"0102\",6]}"),"bare extranonce");
  check(client.process_inbound_line("{\"id\":"+aid+",\"result\":true}"),"authorize");
  client.take_outbound_wire_log();
  const auto authorized_state = client.telemetry_snapshot().state;
  const std::string kev = "d32575e61af49d71fa6c310f6d6befe1fe4ba9e384bc03a16181940e5ceb5251";
  check(client.process_inbound_line(
      R"({"id":null,"method":"mining.inference_request","params":{"reqId":"job\"42","model_id":")" +
      kev + R"(","prompt":"hello","max_tokens":20},"error":null})"), "Kev chat request unhandled");
  frames = client.take_outbound_wire_log();
  google::protobuf::Struct refusal;
  check(frames.size() == 1 && google::protobuf::util::JsonStringToMessage(frames[0], &refusal).ok(),
        "Kev chat reply missing");
  const auto &result = refusal.fields().at("params").struct_value().fields();
  check(refusal.fields().at("method").string_value() == "mining.inference_result" &&
        refusal.fields().at("id").kind_case() == google::protobuf::Value::kNullValue &&
        refusal.fields().at("error").kind_case() == google::protobuf::Value::kNullValue &&
        result.at("reqId").string_value() == "job\"42" &&
        result.at("ok").kind_case() == google::protobuf::Value::kBoolValue && !result.at("ok").bool_value() &&
        result.at("error").string_value() == "decision model does not serve untraced chat",
        "Kev chat refusal changed");
  check(client.process_inbound_line(R"({"method":"mining.challenge","params":[")" + kev +
                                   R"(","pool:challenge/1"]})"), "Kev challenge unhandled");
  const auto challenge = client.take_pending_challenge();
  check(challenge && challenge->model_id_hex == kev && challenge->nonce_hex == "pool:challenge/1",
        "Kev challenge was not queued");
  check(client.submit_challenge_response(challenge->model_id_hex, challenge->nonce_hex, ""),
        "empty Kev challenge response refused");
  frames = client.take_outbound_wire_log();
  check(frames.size() == 1 && frames[0] ==
        R"({"id":null,"method":"mining.challenge_response","params":[")" + kev +
        R"(","pool:challenge/1",""],"error":null})", "Kev challenge response shape changed");
  check(client.telemetry_snapshot().state == authorized_state, "Kev refusal dropped authorization");
  check(client.process_inbound_line("{\"method\":\"mining.set_difficulty\",\"params\":[0.005]}"),"float difficulty");
  auto notify=[&](const std::array<std::uint64_t,4>& words) {
   std::string wire="{\"method\":\"mining.notify\",\"params\":[\"synthetic\",[";
   for(unsigned i=0;i<4;++i){if(i)wire+=',';wire+=std::to_string(words[i]);}
   wire+="],1794413398646,150538576,489221514]}";
   client.process_inbound_line(wire);auto job=client.current_job();check(job.has_value(),"compact job missing");
   for(unsigned w=0;w<4;++w)for(unsigned b=0;b<8;++b)
    check(job->pre_pow[w*8+b]==static_cast<std::uint8_t>(words[w]>>(8*b)),"u64 hash word rounded or wrong endian");
   check(job->protocol_version==3 && job->header.daa_score==150538576 && job->header.timestamp==1794413398646 && job->header.bits==489221514 && job->header.pom_tier==0,"worker work fields missing");
   check(job->nonce_fixed==0x0102000000000000ULL && job->nonce_mask==0x0000ffffffffffffULL,"nonce allocation mismatch");
   check(job->difficulty==0.005,"difficulty lexeme changed");return job->generation;
  };
  using namespace std::chrono_literals;
  auto first_wait = std::async(std::launch::async, [&] {
    return client.wait_for_job(std::nullopt, 3s);
  });
  auto generation=notify({9007199254740993ULL,9223372036854775808ULL,UINT64_MAX,0});
  check(first_wait.wait_for(1s) == std::future_status::ready, "notify did not wake job wait");
  const auto first_job = first_wait.get();
  check(first_job && first_job->generation == generation, "wait returned the wrong generation");
  check(!client.wait_for_job(generation, 1ms), "exhausted generation delivered again");
  client.process_inbound_line("{\"method\":\"set_extranonce\",\"params\":[\"0102\",6]}");
  check(client.current_job()->generation==generation,"identical allocation invalidated work");
  client.process_inbound_line("{\"method\":\"mining.set_extranonce\",\"params\":[\"0103\",6]}");
  check(client.current_job()->generation!=generation && client.current_job()->nonce_fixed==0x0103000000000000ULL,"changed allocation not invalidated");
  client.process_inbound_line("{\"method\":\"set_extranonce\",\"params\":[\"0102\",6]}");
  std::mt19937_64 random(42);
  for(unsigned i=0;i<2000;++i)notify({random(),random(),random(),random()});
  for(const auto *bad:{"18446744073709551616","-1","1.5","1e19"}) {
   bool rejected=false;try{client.process_inbound_line(std::string("{\"method\":\"mining.notify\",\"params\":[\"invalid\",[")+bad+",0,0,0],1,150538576,489221514]}");}catch(const std::exception&){rejected=true;}
   check(rejected,"invalid u64 accepted");
  }
  const std::string strings=R"({"text":"18446744073709551615\" still text","fraction":0.005,"exponent":1e19})";
  check(preserve_json_integers(strings)==strings,"strings or float syntax changed");
  for(const auto *invalid:{"[018446744073709551615]","{18446744073709551615:0}","[18446744073709551615 0]"}) {
   google::protobuf::Value parsed;check(!google::protobuf::util::JsonStringToMessage(preserve_json_integers(invalid),&parsed).ok(),"invalid JSON repaired");
  }
  // H18 must wait for a pool-provided task root even when an H15 result
  // with the same window seed is still cached or arrives in flight.
  const std::string seed_hex(64, '1'), root_hex(64, '2'), zero_hash(64, '0');
  const auto seed = parse_hash32_hex(seed_hex), root = parse_hash32_hex(root_hex);
  client.commit_window_task_root(seed, root);
  protowire::RpcBlockHeader header;
  header.set_timestamp(1);
  header.set_bits(489221514);
  header.set_daascore(consensus::h18_activation_daa);
  header.set_hashmerkleroot(zero_hash);
  header.set_acceptedidmerkleroot(zero_hash);
  header.set_utxocommitment(zero_hash);
  header.set_pruningpoint(zero_hash);
  const auto notify_v4 = [&] {
    const auto bytes = header.SerializeAsString();
    const auto hex = hex_encode_bytes({reinterpret_cast<const std::uint8_t *>(bytes.data()), bytes.size()});
    return client.process_inbound_line(R"({"method":"mining.notify","params":["h18",")" +
        hex + R"(",1,)" + std::to_string(header.daascore()) + R"(,489221514,")" + seed_hex + R"("]})");
  };
  check(notify_v4(), "H18 notify with missing task root was not handled");
  client.commit_window_task_root(seed, root);
  const auto incomplete = client.current_job();
  check(incomplete && incomplete->has_window_seed && !incomplete->has_task_root,
        "an H15 task root was reused for an H18 job");
  header.set_taskroot(root_hex);
  check(notify_v4() && client.current_job()->has_task_root && client.current_job()->task_root == root,
        "the pool-provided H18 task root was not retained");
  client.process_inbound_line("{\"id\":"+sid+",\"result\":[false,\"KaspaStratum/1.0.0\"]}");
  check(client.telemetry_snapshot().state=="ERROR","false subscription accepted");
  auto stop_wait = std::async(std::launch::async, [&] {
    return client.wait_for_job(client.current_generation(), 3s);
  });
  client.stop();
  check(stop_wait.wait_for(1s) == std::future_status::ready && !stop_wait.get(),
        "stop did not release job wait");
  std::cout<<"COMPACT_STRATUM=PASS numeric_u64_words=8004 lossless=true endian=little nonce_alias=true work_fields=true invalid_numbers_rejected=true\n";
 }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
