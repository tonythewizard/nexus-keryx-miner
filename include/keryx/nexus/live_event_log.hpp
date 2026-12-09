#pragma once

#include <cstdint>
#include <cstdlib>
#include <optional>
#include <ostream>
#include <string_view>
#include <syncstream>
#include <tuple>

namespace keryx::nexus {

inline bool verbose_live_event_logs() {
  const auto *value = std::getenv("NEXUS_VERBOSE_LIVE_EVENTS");
  return value && std::string_view(value) == "1";
}

class LiveEventLog {
public:
  explicit LiveEventLog(bool verbose, std::uint64_t interval_ns = 1'000'000'000)
      : verbose_(verbose), interval_ns_(interval_ns) {}

  // Counts events since the previous emitted snapshot, including this event.
  std::uint64_t record(std::uint64_t now_ns, bool changed = false) {
    ++pending_;
    if (!verbose_ && !changed && last_ && now_ns - *last_ < interval_ns_) return 0;
    last_ = now_ns;
    const auto count = pending_;
    pending_ = 0;
    return count;
  }

private:
  bool verbose_;
  std::uint64_t interval_ns_;
  std::optional<std::uint64_t> last_;
  std::uint64_t pending_{};
};

class EscrowBlockLog {
public:
  explicit EscrowBlockLog(bool verbose = verbose_live_event_logs()) : events_(verbose, 5'000'000'000) {}

  void observe(std::ostream &out, std::uint64_t now_ns, std::uint64_t daa,
               std::uint64_t pending_count, std::uint64_t pending_amount, bool claims_enabled) {
    const auto state = std::tuple(pending_count, pending_amount, claims_enabled);
    const bool changed = state_ != state;
    if (!changed && pending_count == 0) return;
    state_ = state;
    if (const auto count = events_.record(now_ns, changed)) {
      std::osyncstream(out) << "ESCROW_WATCHER_BLOCK daa=" << daa
          << " pending_count=" << pending_count << " pending_amount_sompi=" << pending_amount
          << " claim_submission=" << (claims_enabled ? "ENABLED" : "DISABLED")
          << " events=" << count << '\n' << std::flush;
    }
  }

private:
  LiveEventLog events_;
  std::optional<std::tuple<std::uint64_t, std::uint64_t, bool>> state_;
};

} // namespace keryx::nexus
