#pragma once

#include <memory>

#include "keryx/nexus/consensus/pom_v5.hpp"

namespace keryx::nexus {
namespace model {
class ReadOnlyGguf;
class SparseMerkleIndex;
}

struct WalkModelSnapshot {
  consensus::Hash model_id;
  consensus::Hash merkle_root;
  std::uint64_t chunk_count;
  std::uint8_t tier;
  consensus::V5PadSpec pad;
  std::uint64_t daa;
  std::uint64_t generation;
  // Keep the CPU proof inputs alive after the corresponding VRAM is released.
  std::shared_ptr<const model::ReadOnlyGguf> weights;
  std::shared_ptr<const model::SparseMerkleIndex> tree;

  bool matches(std::uint64_t job_daa, std::uint8_t job_tier,
               std::uint64_t job_generation) const {
    if (daa != job_daa || tier != job_tier || generation != job_generation ||
        !weights || !tree)
      return false;
    const auto anchor = consensus::official_tier_anchor(daa, tier);
    return merkle_root == anchor.root && chunk_count == anchor.chunks &&
           (daa < consensus::pom_v5_activation_daa ||
            pad == consensus::official_v5_pad(tier, model_id, merkle_root, daa));
  }
};
}
