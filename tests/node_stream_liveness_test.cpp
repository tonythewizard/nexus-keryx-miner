#include "keryx/nexus/node_stream_liveness.hpp"
#include "keryx/nexus/live_event_log.hpp"
#include <algorithm>
#include <atomic>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <thread>
using keryx::nexus::NodeStreamLiveness;
using Action=NodeStreamLiveness::Action;
void require(bool valid){if(!valid)throw std::runtime_error("node stream liveness regression");}
void check_live_event_sampling() {
  using keryx::nexus::EscrowBlockLog;
  using keryx::nexus::LiveEventLog;
  LiveEventLog verbose(true), templates(false), refreshes(false);
  EscrowBlockLog escrow(false);
  std::ostringstream escrow_lines;
  unsigned baseline = 0, sampled = 0;
  for (std::uint64_t i = 0; i < 1'200; ++i) {
    const auto now = i * 50'000'000; // 20 events/s for 60 seconds
    require(verbose.record(now) == 1);
    baseline += 4; // template, template profile, block_added refresh, escrow
    if (const auto count = templates.record(now)) {
      require(count == (i == 0 ? 1 : 20));
      sampled += 2;
    }
    if (const auto count = refreshes.record(now)) {
      require(count == (i == 0 ? 1 : 20));
      ++sampled;
    }
    escrow.observe(escrow_lines, now, i, 3, 45, true);
  }
  const auto lines = escrow_lines.str();
  sampled += std::count(lines.begin(), lines.end(), '\n');
  require(baseline == 4'800 && sampled == 192);
  require(lines.find("pending_count=3 pending_amount_sompi=45 claim_submission=ENABLED events=100") != std::string::npos);
  escrow.observe(escrow_lines, 60'000'000'000, 1'200, 1, 15, true);
  escrow.observe(escrow_lines, 60'010'000'000, 1'201, 0, 0, false);
  escrow.observe(escrow_lines, 60'020'000'000, 1'202, 0, 0, false);
  require(escrow_lines.str().ends_with("daa=1201 pending_count=0 pending_amount_sompi=0 claim_submission=DISABLED events=1\n"));
  require(templates.record(60'000'000'000, true) == 20);
  require(templates.record(60'001'000'000, true) == 1);
  std::cout << "LIVE_EVENT_LOG=PASS raw_lines_per_min_baseline=" << baseline
            << " raw_lines_per_min_sampled=" << sampled << '\n';
}

int main(){try{
  check_live_event_sampling();
  NodeStreamLiveness s;
  require(s.poll(1'000'000'000'000ULL)==Action::None);
  require(s.begin_wait(0));require(!s.begin_wait(1));require(s.poll(s.probe_ns-1)==Action::None);
  require(s.poll(s.probe_ns)==Action::Probe);require(s.poll(s.probe_ns)==Action::None);
  require(s.poll(2*s.probe_ns)==Action::Probe);
  require(s.poll(s.limit_ns)==Action::Reconnect);require(!s.end_wait());
  require(!s.begin_wait(2*s.limit_ns));require(s.poll(3*s.limit_ns)==Action::None);
  NodeStreamLiveness received;
  require(received.begin_wait(0));require(received.end_wait());
  require(received.poll(100*s.limit_ns)==Action::None); // synchronous AI processing is not silence
  require(received.begin_wait(100*s.limit_ns));
  require(received.poll(100*s.limit_ns+s.probe_ns)==Action::Probe);
  require(received.end_wait());require(received.begin_wait(200*s.limit_ns));
  require(received.poll(200*s.limit_ns-1)==Action::None); // invalid negative clock delta
  require(received.end_wait());
  for(unsigned i=0;i<1000;++i){
    NodeStreamLiveness raced;require(raced.begin_wait(0));
    std::atomic_bool go{false};Action action=Action::None;bool accepted=false;
    std::thread timer([&]{while(!go.load(std::memory_order_acquire)){}action=raced.poll(raced.limit_ns);});
    std::thread reader([&]{while(!go.load(std::memory_order_acquire)){}accepted=raced.end_wait();});
    go.store(true,std::memory_order_release);timer.join();reader.join();
    require(accepted==(action==Action::None)); // exactly one outcome; never a revived timed-out lease
  }
  std::cout<<"NODE_STREAM_LIVENESS=PASS thresholds=30s/90s ai_processing=EXCLUDED timeout_race=1000/1000\n";
}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
