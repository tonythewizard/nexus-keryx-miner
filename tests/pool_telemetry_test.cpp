#include "keryx/nexus/stratum_v4_client.hpp"
#include <google/protobuf/struct.pb.h>
#include <google/protobuf/util/json_util.h>
#include <iostream>
#include <limits>
#include <stdexcept>
using namespace keryx::nexus::stratum;
using Object=google::protobuf::Struct;
using Clock=std::chrono::steady_clock;
void check(bool b,const char *s){if(!b)throw std::runtime_error(s);}
Object parse(const std::string &s){Object o;check(google::protobuf::util::JsonStringToMessage(s,&o).ok(),"invalid wire JSON");return o;}
std::string method(const std::string&s){return parse(s).fields().at("method").string_value();}
std::uint64_t id(const std::string&s){return static_cast<std::uint64_t>(parse(s).fields().at("id").number_value());}
void reply(StratumV4Client &c,std::uint64_t n,std::string_view body){check(c.process_inbound_line("{\"id\":"+std::to_string(n)+","+std::string(body)+"}"),"reply not handled");}
void notify(StratumV4Client &client, std::uint64_t daa) {
 check(client.process_inbound_line("{\"method\":\"mining.notify\",\"params\":[\"synthetic\",[1,2,3,4],1794413398646," +
       std::to_string(daa) + ",489221514]}"), "synthetic job rejected");
}
std::string authorize(StratumV4Client &c,Clock::time_point now){
 check(c.connect_and_handshake_once(),"mock handshake failed");auto h=c.take_outbound_wire_log();check(h.size()==2,"handshake sent unsolicited metadata");
 check(parse(h[0]).fields().at("params").list_value().values(0).string_value()==nexus_pool_agent,"Nexus impersonated another miner");
 c.poll_pool_extensions(now);check(c.take_outbound_wire_log().empty(),"metadata before authorization");
 reply(c,id(h[1]),"\"result\":true,\"error\":null");c.poll_pool_extensions(now);check(c.take_outbound_wire_log().empty(),"metadata before subscribe ACK");
 reply(c,id(h[0]),"\"result\":[[],\"aa\",7],\"error\":null");c.poll_pool_extensions(now);auto frames=c.take_outbound_wire_log();
 check(frames.size()==2&&method(frames[0])=="mining.declare_capabilities"&&method(frames[1])=="mining.hello","post-auth extension order incorrect");
 check(parse(frames[0]).fields().at("params").list_value().values_size()==0,"unqualified pool AI route advertised models");return frames[1];
}
int main(){try{
 StratumClientConfig cfg;cfg.pool_url="stratum+tcp://127.0.0.1:1";cfg.worker="synthetic";
 cfg.pool_telemetry.enabled=true;cfg.pool_telemetry.interval_seconds=1;
 cfg.pool_telemetry.model_id="bd34568cd89f5f19c6c3a6e1a61b929bc868709409eaad8e672d85f3c1eb5710";cfg.declared_model_id_hex=cfg.pool_telemetry.model_id;cfg.pool_telemetry.build="cuda";
 cfg.pool_telemetry.devices={{0,"NVIDIA","synthetic GPU"}};
 auto unqualified=cfg;unqualified.pool_telemetry.trace_ready=true;bool refused=false;
 try{StratumV4Client unsafe(unqualified);}catch(const std::runtime_error&){refused=true;}
 check(refused,"unqualified pool AI route enabled by configuration");
 for (const auto &host : {"krx.suprnova.cc", "stratum-eu2.suprnova.cc", "stratum-us.suprnova.cc", "s1.keryxpool.com", "communistpool.com", "custom.invalid"}) {
  for (const bool h16 : {false, true}) {
   auto probe_cfg=cfg;probe_cfg.pool_url=std::string("stratum+tcp://")+host+":4404";
   probe_cfg.h16_protocol_compatible=h16;
   StratumV4Client probe(probe_cfg);probe.enable_loopback_test_mode(true);
   check(probe.connect_and_handshake_once(),"compatibility handshake failed");
   auto handshake=probe.take_outbound_wire_log();
   const auto agent=parse(handshake[0]).fields().at("params").list_value().values(0).string_value();
   const bool expected=h16&&std::string_view(host).ends_with(".suprnova.cc");
   const bool expected_kp=std::string_view(host)=="s1.keryxpool.com"||std::string_view(host)=="keryxpool.com"||std::string_view(host)=="communistpool.com";
   std::string expected_agent=nexus_pool_agent;
   if(expected)expected_agent="keryx-miner/0.6.4-compatible (Nexus/0.0.5-dev; native-H18)";
   else if(expected_kp)expected_agent="keryx-miner/0.6.4";
   check(agent==expected_agent,"compatibility agent scope/admission incorrect");
  }
 }
 const auto t=Clock::now();StratumV4Client c(cfg);c.enable_loopback_test_mode(true);c.update_pool_work(0,t);
 const auto hello=authorize(c,t);
 check(c.process_inbound_line("{\"id\":41,\"method\":\"mining.ai_request\",\"params\":[]}"),"pool AI request unhandled");
 auto decline=c.take_outbound_wire_log();check(decline.size()==1&&decline[0].find("46")!=std::string::npos,"unqualified AI request silently swallowed");auto obj=parse(hello).fields().at("params").list_value().values(0).struct_value();
 check(obj.fields().at("v").number_value()==1&&obj.fields().at("trace").number_value()==0,"schema or trace capability incorrect");
 check(obj.fields().at("miner").struct_value().fields().at("name").string_value()=="nexus-keryx-miner","miner identity forged");
 check(hello.find("hostname")==std::string::npos&&hello.find("uuid")==std::string::npos,"unrequested persistent host identity leaked");
 reply(c,id(hello),"\"result\":true,\"error\":null");
 c.poll_pool_extensions(t+std::chrono::seconds(29));check(c.take_outbound_wire_log().empty(),"telemetry minimum interval violated");
 c.update_pool_work(3000,t+std::chrono::seconds(30));c.poll_pool_extensions(t+std::chrono::seconds(30));auto frames=c.take_outbound_wire_log();
 check(frames.size()==1&&method(frames[0])=="mining.telemetry","dynamic frame missing");
 auto metrics=parse(frames[0]).fields().at("params").list_value().values(0).struct_value();
 check(metrics.fields().at("hashrate_total").number_value()==100,"measured completed-walk rate incorrect");
 check(metrics.fields().at("models").list_value().values_size()==0,"unverified pool trace serving advertised");
 c.poll_pool_extensions(t+std::chrono::seconds(60));frames=c.take_outbound_wire_log();check(frames.size()==1,"stale sample frame missing");
 metrics=parse(frames[0]).fields().at("params").list_value().values(0).struct_value();check(!metrics.fields().contains("hashrate_total"),"missing data invented zero hashrate");
 c.update_pool_work(3000,t+std::chrono::seconds(60));c.set_ai_inference_busy(true);
 c.update_pool_work(3000,t+std::chrono::seconds(90));c.poll_pool_extensions(t+std::chrono::seconds(91));frames=c.take_outbound_wire_log();
 check(frames.size()==2,"periodic capability refresh missing");metrics=parse(frames.back()).fields().at("params").list_value().values(0).struct_value();
 check(metrics.fields().at("hashrate_total").number_value()==0&&metrics.fields().at("busy").bool_value(),"measured AI pause not distinguished from missing data");
 reply(c,id(frames.back()),"\"result\":null,\"error\":[20,\"unknown method\",null]");
 auto state=c.telemetry_snapshot();check(state.pool_telemetry_state=="UNSUPPORTED"&&state.rejected_shares==0&&state.accepted_shares==0,"metadata failure altered share receipts");
 c.poll_pool_extensions(t+std::chrono::seconds(120));check(c.take_outbound_wire_log().empty(),"unsupported extension was retried in same session");
 const auto reconnect=Clock::now();
 const auto next=authorize(c,reconnect);check(c.telemetry_snapshot().pool_telemetry_state=="HELLO_SENT","failover retained old session status");
 c.update_pool_work(6000,reconnect+std::chrono::seconds(30));c.poll_pool_extensions(reconnect+std::chrono::seconds(30));frames=c.take_outbound_wire_log();
 check(c.telemetry_snapshot().pool_telemetry_state=="ACK_UNKNOWN","old pool ACK attributed to new session");
 reply(c,id(next),"\"result\":false,\"error\":null");check(c.telemetry_snapshot().pool_telemetry_state=="REJECTED","negative metadata result accepted");
 c.set_ai_inference_busy(false);
 c.qualify_pool_ai();
 check(!c.telemetry_snapshot().pool_trace_ready, "trace advertised before the first job");
 check(c.process_inbound_line(R"({"id":76,"method":"mining.ai_request","params":[]})") &&
       !c.take_pool_ai() && c.take_outbound_wire_log().empty(),
       "DAA-dependent request did not wait for the first job");
 notify(c, keryx::nexus::consensus::pom_v5_activation_daa);
 check(c.telemetry_snapshot().pool_trace_ready, "pre-H18 job did not enable qualified traces");
 const auto deferred = c.take_pool_ai();
 check(deferred && deferred->request_id == 76 && deferred->job_daa == keryx::nexus::consensus::pom_v5_activation_daa,
       "waiting request did not inherit the first job DAA");
 c.poll_pool_extensions(reconnect+std::chrono::seconds(31));c.take_outbound_wire_log();
 check(c.process_inbound_line("{\"method\":\"mining.ai_request\",\"params\":[]}"),"qualified AI request unhandled");
 auto task=c.take_pool_ai();check(task.has_value(),"qualified AI request not queued");
 check(c.submit_pool_ai_result(task->scope,"{\"method\":\"mining.ai_response\",\"params\":[]}"),"AI result not written");
 frames=c.take_outbound_wire_log();check(frames.size()==1,"AI result frame count");
 reply(c,id(frames[0]),"\"result\":null,\"error\":[20,\"synthetic AI rejection\",null]");
 check(c.telemetry_snapshot().rejected_shares==0,"AI rejection counted as rejected share");
 check(!c.submit_pool_ai_result("another-pool","{\"method\":\"mining.ai_response\",\"params\":[]}"),"AI result crossed pool scope");
 check(!c.decline_pool_ai(*task),"AI request without an ID declined");check(c.take_outbound_wire_log().empty(),"uncorrelated decline sent");
 check(c.process_inbound_line("{\"id\":77,\"method\":\"mining.ai_request\",\"params\":[]}"),"identified AI request unhandled");
 auto unserved=c.take_pool_ai();check(unserved&&unserved->request_id==77u&&unserved->method=="mining.ai_request","AI request ID not retained");
 auto moved=*unserved;moved.scope="another-pool";check(!c.decline_pool_ai(moved),"AI decline crossed pool scope");
 check(c.decline_pool_ai(*unserved),"unserved AI request not declined");frames=c.take_outbound_wire_log();
 {auto o=parse(frames.at(0));const auto &e=o.fields().at("error").list_value();
  check(frames.size()==1&&id(frames[0])==77&&e.values(0).number_value()==46,"unserved AI request not declined as busy");}
 check(c.process_inbound_line("{\"id\":78,\"method\":\"mining.ai_opening\",\"params\":[]}"),"identified opening unhandled");
 auto opening=c.take_pool_ai();check(opening&&!c.decline_pool_ai(*opening)&&c.take_outbound_wire_log().empty(),"audit opening declined as busy");
 const auto live_request = [&](char model, unsigned id) {
  check(c.process_inbound_line("{\"id\":" + std::to_string(id) +
        ",\"method\":\"mining.ai_request\",\"params\":[0,0,0,\"" +
        (model == '3' ? cfg.declared_model_id_hex : std::string(64, model)) + "\",0]}"), "replay-time request not handled");
 };
 const auto check_wait = [](const auto &message, std::chrono::seconds wait) {
  check(message && message->busy_deadline &&
        *message->busy_deadline - message->received_at == wait, "wrong replay wait budget");
 };
 c.set_ai_inference_busy(true);
 live_request('4', 100);
 check(!c.pool_ai_replay_yield_requested(), "different model preempted opening");
 c.set_ai_inference_busy(false);
 check_wait(c.take_pool_ai(), std::chrono::seconds(5));
 for (unsigned attempt = 0; attempt < 2; ++attempt) {
  c.set_ai_inference_busy(true);
  live_request('3', 101 + attempt);
  check(c.pool_ai_replay_yield_requested(), "same model did not preempt opening");
  c.finish_pool_ai_replay(*opening, true);
  c.set_ai_inference_busy(false);
  auto live = c.take_pool_ai();
  check(live && live->request_id == 101 + attempt, "replay resumed before live request");
  check_wait(live, std::chrono::seconds(20));
  opening = c.take_pool_ai();
  check(opening && opening->request_id == 78 && opening->yield_count == attempt + 1,
        "yielded opening did not resume with its original identity");
 }
 c.set_ai_inference_busy(true);
 live_request('3', 103);
 check(!c.pool_ai_replay_yield_requested(), "opening yielded more than twice");
 c.finish_pool_ai_replay(*opening, false);
 c.set_ai_inference_busy(false);
 check_wait(c.take_pool_ai(), std::chrono::seconds(5));
 c.set_ai_inference_busy(true);
 check(c.process_inbound_line("{\"id\":79,\"method\":\"mining.ai_request\",\"params\":[]}"),"busy request unhandled");
 check(!c.take_pool_ai()&&c.take_outbound_wire_log().empty(),"busy request did not wait");
 c.set_ai_inference_busy(false);
 auto resumed=c.take_pool_ai();
 check(resumed&&resumed->request_id==79u,"waiting request lost after release");
 c.set_ai_inference_busy(true);
 check(c.process_inbound_line("{\"id\":80,\"method\":\"mining.ai_request\",\"params\":[]}"),"busy expiry request unhandled");
 c.poll_pool_extensions(std::chrono::steady_clock::now()+std::chrono::seconds(31));
 frames=c.take_outbound_wire_log();
 check(!frames.empty()&&id(frames.front())==80u&&
       parse(frames.front()).fields().at("error").list_value().values(0).number_value()==46,
       "expired request did not receive busy");
 c.set_ai_inference_busy(false);
 check(!c.take_pool_ai(),"expired request was dispatched");
 check(c.telemetry_snapshot().rejected_shares==0,"AI decline counted as rejected share");
 c.record_local_stale_drop("synthetic-job", 1, "proof");
 const auto separated=c.telemetry_snapshot();
 check(separated.stale_shares==1&&separated.stale_share_replies==0,
       "local stale discard counted as a pool reply");
 auto json=pool_metrics_json(cfg.pool_telemetry,0,{},std::numeric_limits<std::uint64_t>::max(),0,0,false);
 check(json.find("18446744073709551615")!=std::string::npos,"u64 receipt count rounded through double");
 auto invalid=cfg.pool_telemetry;invalid.devices.push_back(invalid.devices[0]);bool denied=false;
 try{pool_hello_json(invalid);}catch(const std::invalid_argument&){denied=true;}check(denied,"duplicate GPU mapping accepted");
 {
  StratumV4Client w(cfg);w.enable_loopback_test_mode(true);const auto hi=authorize(w,t);
  reply(w,id(hi),"\"result\":true,\"error\":null");w.qualify_pool_ai();
  notify(w, keryx::nexus::consensus::pom_v5_activation_daa);
  w.poll_pool_extensions(t+std::chrono::seconds(1));w.take_outbound_wire_log();
  w.set_pool_mining_available(false);w.poll_pool_extensions(t+std::chrono::seconds(2));
  const auto withdrawn=w.take_outbound_wire_log();bool empty_caps=false,empty_models=false;
  for(const auto &frame:withdrawn){auto o=parse(frame);const auto m=o.fields().at("method").string_value();
   if(m=="mining.declare_capabilities")empty_caps=o.fields().at("params").list_value().values_size()==0;
   if(m=="mining.telemetry")empty_models=o.fields().at("params").list_value().values(0).struct_value().fields().at("models").list_value().values_size()==0;
  }
  check(empty_caps&&empty_models,"OOM withdrawal still advertised mined models");
  check(w.process_inbound_line("{\"id\":99,\"method\":\"mining.ai_request\",\"params\":[]}"),"withdrawn AI request unhandled");
  check(!w.take_pool_ai(),"withdrawn model accepted a new request");w.take_outbound_wire_log();
  check(w.process_inbound_line("{\"method\":\"mining.ai_opening\",\"params\":[]}"),"retained opening unhandled");
  check(w.take_pool_ai().has_value(),"OOM withdrawal abandoned retained openings");
 }
 check(c.process_inbound_line(R"({"id":81,"method":"mining.ai_request","params":[]})"), "queued request unhandled");
 const auto h18 = keryx::nexus::consensus::h18_activation_daa;
 notify(c, h18);
 const auto h18_generation = c.current_generation();
 notify(c, h18 - 1);
 check(c.current_generation() == h18_generation && c.current_job()->daa_score == h18,
       "late pre-H18 notify replaced the H18 job");
 check(!c.take_pool_ai() && !c.telemetry_snapshot().pool_trace_ready,
       "H18 reused the pre-H18 dispatcher for a queued request");
 frames = c.take_outbound_wire_log();
 check(frames.size() == 1 && id(frames.front()) == 81, "retired request was silently dropped");
 check(!c.submit_pool_ai_result(task->scope, R"({"method":"mining.ai_response","params":[]})", task->job_daa),
       "an in-flight answer from the retired route was sent");
 c.poll_pool_extensions(reconnect+std::chrono::seconds(32));
 frames = c.take_outbound_wire_log();
 check(!frames.empty() && method(frames.front()) == "mining.declare_capabilities" &&
       parse(frames.front()).fields().at("params").list_value().values_size() == 0,
       "H18 did not withdraw pre-H18 capabilities");
 const std::string kev_model = "d32575e61af49d71fa6c310f6d6befe1fe4ba9e384bc03a16181940e5ceb5251";
 for (const auto *host : {"krx.suprnova.cc", "communistpool.com", "s1.keryxpool.com",
                           "nodvexa.eu", "cryo-pool.invalid", "custom.invalid"}) {
  auto kev_cfg = cfg;
  kev_cfg.pool_url = std::string("stratum+tcp://") + host + ":4404";
  kev_cfg.declared_model_id_hex = kev_cfg.pool_telemetry.model_id = kev_model;
  StratumV4Client kev(kev_cfg);
  kev.enable_loopback_test_mode(true);
  kev.qualify_pool_ai();
  check(kev.connect_and_handshake_once(), "H18 mock handshake failed");
  const auto handshake = kev.take_outbound_wire_log();
  reply(kev, id(handshake.at(0)), R"("result":[[],"ab",7],"error":null)");
  check(kev.take_outbound_wire_log().empty(), "H18 capability sent before authorization");
  reply(kev, id(handshake.at(1)), R"("result":true,"error":null)");
  const auto check_declaration = [&](const auto &wire, bool ready) {
    const auto parsed = parse(wire);
    const auto &fields = parsed.fields();
    const auto &models = fields.at("params").list_value().values();
    check(fields.at("method").string_value() == "mining.declare_capabilities" &&
          fields.at("id").kind_case() == google::protobuf::Value::kNullValue &&
          fields.at("error").kind_case() == google::protobuf::Value::kNullValue &&
          models.size() == (ready ? 1 : 0) &&
          (!ready || models.Get(0).string_value() == kev_model), "H18 capability envelope or model mismatch");
  };
  frames = kev.take_outbound_wire_log();
  check(frames.size() == 1, "H18 capability was not sent inline after authorize");
  check_declaration(frames.at(0), true);
  const auto tick = Clock::now();
  kev.poll_pool_extensions(tick);
  frames = kev.take_outbound_wire_log();
  check(frames.size() == 1 && method(frames.at(0)) == "mining.hello", "H18 hello absent");
  const auto check_metadata = [&](const auto &wire) {
    const auto parsed = parse(wire);
    const auto &metadata = parsed.fields().at("params").list_value().values(0).struct_value().fields();
    check(metadata.at("trace").number_value() == 1 &&
          metadata.at("models").list_value().values(0).string_value() == kev_model,
          "H18 metadata omitted trace-ready Kev-4B");
  };
  check_metadata(frames.at(0));
  const auto at = [&](int seconds) { return tick + std::chrono::seconds(seconds); };
  notify(kev, h18 - 1);
  kev.poll_pool_extensions(at(1));
  frames = kev.take_outbound_wire_log();
  check_declaration(frames.at(0), false);
  notify(kev, h18);
  kev.poll_pool_extensions(at(2));
  frames = kev.take_outbound_wire_log();
  check_declaration(frames.at(0), true);
  check_metadata(frames.at(1));
  kev.poll_pool_extensions(at(32));
  frames = kev.take_outbound_wire_log();
  check(frames.size() == 1 && method(frames.at(0)) == "mining.telemetry", "H18 metrics absent");
  check_metadata(frames.at(0));
  kev.poll_pool_extensions(at(92));
  frames = kev.take_outbound_wire_log();
  check_declaration(frames.at(0), true);

  kev.process_inbound_line(R"({"id":82,"method":"mining.ai_request","params":[]})");
  const auto request = kev.take_pool_ai();
  check(request && request->request_id == 82 && request->job_daa == h18, "H18 request was not dispatched");
  constexpr auto result = R"({"method":"mining.ai_response","params":[]})";
  check(!kev.submit_pool_ai_result(request->scope, result, request->job_daa,
                                 request->connection_epoch + 1), "H18 result accepted a wrong epoch");
  check(kev.take_outbound_wire_log().empty(), "wrong-epoch result reached the wire");
  check(kev.submit_pool_ai_result(request->scope, result, request->job_daa,
                                 request->connection_epoch), "H18 result was not sent");
  kev.take_outbound_wire_log();
  kev.set_pool_mining_available(false);
  kev.poll_pool_extensions(at(93));
  frames = kev.take_outbound_wire_log();
  check_declaration(frames.at(0), false);
 }
 std::cout<<"POOL_TELEMETRY=PASS honest_agent=true post_auth=true measured_rate=true stale_omitted=true pause_zero=true receipt_isolation=true reconnect_reset=true bounded_identity=true mainnet_shares=0\n";return 0;
}catch(const std::exception&e){std::cerr<<"POOL_TELEMETRY=FAIL "<<e.what()<<'\n';return 1;}}
