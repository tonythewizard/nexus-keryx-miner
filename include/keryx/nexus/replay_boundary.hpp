#pragma once

#include <functional>
#include <utility>

namespace keryx::nexus::ai {

struct OpeningReplayYielded {};

// The opening and its synchronous runtime callbacks share a worker thread.
// Keep a yielded boundary sticky when a C ABI callback translates the exception.
class OpeningReplayBoundary {
public:
  explicit OpeningReplayBoundary(std::function<bool()> requested)
      : requested_(std::move(requested)), previous_(active_) { active_ = this; }
  ~OpeningReplayBoundary() { active_ = previous_; }
  OpeningReplayBoundary(const OpeningReplayBoundary &) = delete;
  OpeningReplayBoundary &operator=(const OpeningReplayBoundary &) = delete;

  static void checkpoint() {
    if (active_ && (active_->yielded_ || (active_->requested_ && active_->requested_()))) {
      active_->yielded_ = true;
      throw OpeningReplayYielded{};
    }
  }

private:
  std::function<bool()> requested_;
  OpeningReplayBoundary *previous_;
  bool yielded_{};
  inline static thread_local OpeningReplayBoundary *active_{};
};

}
