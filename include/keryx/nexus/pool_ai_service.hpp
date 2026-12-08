#pragma once
#include "keryx/nexus/ai_response_service.hpp"
#include <filesystem>
#include <functional>
#include <mutex>

namespace keryx::nexus::ai {
// Synchronous worker-side adapter. Its caller owns GPU scheduling; the Stratum
// I/O thread only queues bounded requests and sends these unsigned results.
class PoolAiService {
public:
  using Hash = std::array<std::uint8_t, 32>;
  struct Capture {
    AiTracedAnswer answer;
    std::vector<std::uint8_t> record;
  };
  using Infer =
      std::function<Capture(std::string_view, std::uint32_t, const Hash &, std::uint32_t)>;
  using Open = std::function<std::vector<std::uint8_t>(
      std::span<const std::uint8_t>, const Hash &, const Hash &, const Hash &,
      std::span<const std::uint64_t>, std::span<const std::uint8_t>)>;
  struct H18Callbacks {
    // The capture must contain the finalized Tier 0 position and sequence
    // leaves and the ABI16 decision rows. The caller owns the GPU lease.
    std::function<opoi::KevDecisionTrace(
        std::string_view prompt_bytes, const Hash &request, std::uint32_t prompt_len)> infer;
    // Replay and independently verify each proof with the admitted model.
    // accepted_daa is the stored job DAA and draw_seed is the pool's seed
    // parameter. Return chain piece(s), attention,
    // recurrent, decision and residual for the initial opening, or one
    // attention piece for a continuation. The pool wraps and signs them.
    std::function<std::vector<std::vector<std::uint8_t>>(
        const opoi::KevDecisionTrace &, const H18DecisionAuditContext &,
        const Hash &request, std::span<const std::uint64_t> path,
        std::span<const std::uint8_t> previous)> open;
  };
  PoolAiService(std::filesystem::path, const Hash &, Infer, Open, H18Callbacks = {});
  void self_test_h18();
  // Returns method+params, never a signed transaction or a share receipt.
  std::string handle(std::string_view pool_scope, std::string_view worker,
                     std::string_view wire, std::uint64_t job_daa = 0,
                     std::function<bool()> replay_yield_requested = {});

private:
  std::filesystem::path root_;
  Hash model_;
  Infer infer_;
  Open open_;
  H18Callbacks h18_;
  std::mutex mutex_;
};
} // namespace keryx::nexus::ai
