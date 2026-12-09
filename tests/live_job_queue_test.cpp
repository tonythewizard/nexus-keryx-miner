#include "keryx/nexus/live_job_queue.hpp"
#include "keryx/nexus/startup_readiness.hpp"

#include <iostream>
#include <stdexcept>

using namespace keryx::nexus;

TemplateFields fields(std::uint8_t marker, std::uint8_t response_marker = 0) {
  TemplateFields f;
  f.network = "mainnet";
  f.response_wire = {response_marker ? response_marker : marker, 1};
  f.block_wire = {marker, 2};
  f.consensus_identity_wire = {marker, 2};
  f.node_synced = true;
  return f;
}

void check_startup_parity_boundaries() {
  for (const auto invalidated_at : {0, 1, 2}) {
    LiveJobQueue queue;
    (void)queue.publish(fields(1));
    const auto sample = queue.wait_pop();
    int completed_stages = 0;
    for (const auto stage : {0, 1, 2}) { // gather, artifacts, independent verification
      if (stage == invalidated_at) (void)queue.publish(fields(2));
      if (expired_startup_parity_sample(sample->lease, false)) break;
      ++completed_stages;
    }
    if (completed_stages != invalidated_at || expired_startup_parity_sample(sample->lease, true))
      throw std::runtime_error("expired startup sample continued or winner was discarded");
    const auto replacement = queue.wait_pop();
    if (expired_startup_parity_sample(replacement->lease, false))
      throw std::runtime_error("replacement startup sample was discarded");
    (void)queue.begin_refresh();
    if (expired_startup_parity_sample(replacement->lease, false) ||
        queue.submission_allowed(replacement->generation))
      throw std::runtime_error("unresolved refresh was treated as expired or allowed readiness");
  }
}

int main() {
  try {
    check_startup_parity_boundaries();
    LiveJobQueue queue;
    if (queue.publish(fields(1)) != LiveJobQueue::PublishResult::Published)
      throw std::runtime_error("first job was not published");
    auto first = queue.wait_pop();
    if (!first || first->generation != 1 || !first->lease.valid())
      throw std::runtime_error("first job snapshot/lease invalid");
    if (!queue.begin_refresh() || queue.admission_allowed(1) ||
        queue.submission_allowed(1) || !first->lease.valid())
      throw std::runtime_error("refresh must pause admission without prematurely invalidating the lease");
    if (queue.begin_refresh())
      throw std::runtime_error("duplicate notification was not coalesced while refresh was pending");
    if (queue.publish(fields(1, 77)) != LiveJobQueue::PublishResult::Duplicate)
      throw std::runtime_error("duplicate template was not deduplicated");
    if (!first->lease.valid()) throw std::runtime_error("duplicate invalidated active job");
    if (queue.current_generation() != 1 || !queue.admission_allowed(1) || !queue.submission_allowed(1))
      throw std::runtime_error("identical canonical job changed generation or failed to resume");
    auto resumed = queue.wait_pop();
    if (!resumed || resumed->generation != 1 || !resumed->lease.valid())
      throw std::runtime_error("identical refresh did not resume the same job lease");

    auto changed = fields(2);
    changed.consensus_identity_wire = {2, 9}; // a consensus-bearing header/parent/target change
    if (queue.publish(std::move(changed)) != LiveJobQueue::PublishResult::Published)
      throw std::runtime_error("replacement job was not published");
    if (first->lease.valid() || queue.submission_allowed(1))
      throw std::runtime_error("new generation did not stale old work");
    auto second = queue.wait_pop();
    if (!second || second->generation != 2 || !second->lease.valid())
      throw std::runtime_error("second generation invalid");

    queue.invalidate_for_virtual_chain_change();
    if (second->lease.valid() || queue.current_generation())
      throw std::runtime_error("selected-parent change left an active generation");
    if (queue.admission_allowed(3))
      throw std::runtime_error("virtual-chain refresh admitted work before the replacement snapshot");
    if (queue.publish(fields(3)) != LiveJobQueue::PublishResult::Published)
      throw std::runtime_error("reconnected job was not published");
    auto third = queue.wait_pop();
    if (!third || third->generation != 3 || !third->lease.valid())
      throw std::runtime_error("generation did not remain monotone across reconnect");
    queue.close();
    if (third->lease.valid() || queue.wait_pop())
      throw std::runtime_error("cooperative close did not invalidate and wake consumer");
    if (queue.published_count() != 3 || queue.duplicate_count() != 1)
      throw std::runtime_error("queue counters mismatch");
    LiveJobQueue era_queue;
    const auto gate = consensus::h18_activation_daa;
    auto pre_h18 = fields(4);
    pre_h18.daa_score = gate - 1;
    auto post_h18 = fields(5);
    post_h18.daa_score = gate + 1;
    if (era_queue.publish(pre_h18) != LiveJobQueue::PublishResult::Published)
      throw std::runtime_error("pre-H18 job refused before the gate");
    auto retired = era_queue.wait_pop();
    if (era_queue.publish(post_h18) != LiveJobQueue::PublishResult::Published ||
        retired->lease.valid() || era_queue.submission_allowed(retired->generation))
      throw std::runtime_error("H18 did not retire the old generation");
    auto current = era_queue.wait_pop();
    if (era_queue.publish(pre_h18) != LiveJobQueue::PublishResult::RetiredEra ||
        !era_queue.owns_snapshot(*current))
      throw std::runtime_error("late pre-H18 job displaced H18 work");
    era_queue.invalidate();
    if (era_queue.publish(pre_h18) != LiveJobQueue::PublishResult::RetiredEra)
      throw std::runtime_error("job invalidation reset the model era");
    post_h18.daa_score = gate;
    if (era_queue.publish(post_h18) != LiveJobQueue::PublishResult::Published)
      throw std::runtime_error("same-era DAA regression was refused");
    std::cout << "LIVE_JOB_QUEUE=PASS canonical_duplicate_same_generation=true duplicate_refresh_coalesced=true virtual_chain_immediate_invalidation=true monotone_generations=3 stale_cancel=PASS close=PASS\n";
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "LIVE_JOB_QUEUE=FAIL " << e.what() << '\n';
    return 1;
  }
}
