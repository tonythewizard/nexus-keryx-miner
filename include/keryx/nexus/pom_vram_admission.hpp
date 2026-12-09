#pragma once
#include "keryx/nexus/consensus/pom_v4.hpp"
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string_view>
namespace keryx::nexus {
// Host resource policy only: does not change consensus pad size or proof bytes.
enum class PomAdmissionPhase { PadAdmission, FoldAdmission, CudaOom, TierUnassigned };

constexpr std::string_view pom_admission_phase(PomAdmissionPhase phase) noexcept {
  switch (phase) {
    case PomAdmissionPhase::PadAdmission: return "pad_admission";
    case PomAdmissionPhase::FoldAdmission: return "fold_admission";
    case PomAdmissionPhase::CudaOom: return "cuda_oom";
    case PomAdmissionPhase::TierUnassigned: return "tier_unassigned";
  }
  return "unknown";
}

constexpr std::string_view pom_admission_pause_reason(PomAdmissionPhase phase) noexcept {
  switch (phase) {
    case PomAdmissionPhase::PadAdmission: return "POM_PAD_ADMISSION_DENIED";
    case PomAdmissionPhase::FoldAdmission: return "POM_FOLD_ADMISSION_DENIED";
    case PomAdmissionPhase::CudaOom: return "POM_CUDA_OOM";
    case PomAdmissionPhase::TierUnassigned: return "POM_TIER_UNASSIGNED";
  }
  return "UNKNOWN";
}

constexpr std::string_view pom_admission_mining_state(PomAdmissionPhase phase) noexcept {
  return phase == PomAdmissionPhase::TierUnassigned ? "PAUSED" : "DEGRADED_NO_VRAM";
}

struct PomVramBudget {
  static constexpr std::uint64_t default_reserve_bytes = 128ULL * 1024 * 1024;
  // Allow for allocator rounding independently for each new device allocation.
  static constexpr std::uint64_t alignment_per_allocation = 64ULL * 1024;
  std::uint64_t pad_bytes{}, fold_bytes{}, metadata_bytes{}, trace_bytes{}, other_bytes{};
  std::uint64_t alignment_bytes{}, reserve_bytes{default_reserve_bytes};
  std::optional<std::uint64_t> free_bytes;

  std::uint64_t requested_bytes() const noexcept { return shortfall(0, 0, 0); }
  std::uint64_t required_bytes() const noexcept { return shortfall(0, alignment_bytes, reserve_bytes); }
  std::optional<std::uint64_t> deficit_bytes() const noexcept {
    if (!free_bytes) return std::nullopt;
    return shortfall(*free_bytes, alignment_bytes, reserve_bytes);
  }
  bool fits() const noexcept { return deficit_bytes() == 0; }

 private:
  std::uint64_t shortfall(std::uint64_t available, std::uint64_t alignment, std::uint64_t reserve) const noexcept {
    std::uint64_t deficit = 0;
    for (const auto bytes : {pad_bytes, fold_bytes, metadata_bytes, trace_bytes, other_bytes, alignment, reserve}) {
      const auto covered = std::min(bytes, available);
      available -= covered;
      deficit += std::min(bytes - covered, std::numeric_limits<std::uint64_t>::max() - deficit);
    }
    return deficit;
  }
};

inline constexpr auto pom_v5_trace_offset_bytes = consensus::walk_steps * sizeof(std::uint64_t);
inline constexpr auto pom_v5_trace_state_bytes = (consensus::walk_steps + 1) * consensus::tile_bytes;

inline PomVramBudget pom_fold_trace_budget(std::uint64_t pending_folds, bool trace, std::uint64_t free) {
  const auto allocations = (pending_folds != 0 ? 1U : 0U) + (trace ? 2U : 0U);
  return {.fold_bytes = pending_folds,
          .trace_bytes = trace ? pom_v5_trace_offset_bytes + pom_v5_trace_state_bytes : 0,
          .alignment_bytes = allocations * PomVramBudget::alignment_per_allocation,
          .free_bytes = free};
}

inline PomVramBudget pom_v5_budget(std::uint64_t pad, std::uint64_t metadata,
                                  std::uint64_t pending_folds, std::uint64_t free) {
  auto budget = pom_fold_trace_budget(pending_folds, true, free);
  budget.pad_bytes = pad;
  budget.metadata_bytes = metadata;
  budget.alignment_bytes += 4 * PomVramBudget::alignment_per_allocation; // Pad, bases, prefix, LUT.
  return budget;
}

class PomVramAdmissionDenied final: public std::runtime_error {
 public:
  const PomVramBudget budget;
  const PomAdmissionPhase phase;
  explicit PomVramAdmissionDenied(PomVramBudget budget, PomAdmissionPhase phase)
    :std::runtime_error("POM_VRAM_ADMISSION_DENIED"),budget(budget),phase(phase){}
};
inline void require_pom_vram(PomVramBudget budget, PomAdmissionPhase phase) {
  if (!budget.fits()) throw PomVramAdmissionDenied(budget, phase);
}
// Called outside GPU ownership. Failed admissions do not block AI/RPC polling.
class PomAdmissionBackoff {
 public:
  using Clock=std::chrono::steady_clock;
  bool due(Clock::time_point now)const noexcept{std::lock_guard lock(mutex_);return now>=next_;}
  bool degraded()const noexcept{std::lock_guard lock(mutex_);return failures_!=0;}
  std::uint64_t deny(Clock::time_point now){
    std::lock_guard lock(mutex_);failures_=std::min(failures_+1,6U);
    const auto ms=std::min<std::uint64_t>(1000ULL<<(failures_-1),30000);
    next_=now+std::chrono::milliseconds(ms);return ms;
  }
  bool recovered() noexcept{std::lock_guard lock(mutex_);const bool changed=failures_!=0;failures_=0;next_={};return changed;}
 private:mutable std::mutex mutex_;unsigned failures_{};Clock::time_point next_{};
};
}
