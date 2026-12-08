# Upstream protocol integration

The first integration increment imports the unmodified `inference` crate from
Keryx miner commit `4f46a984adc33fdbf51f390526d41622448c4fc2`. Its source hashes
are recorded in `vendor/keryx-inference-v057/inference/UPSTREAM.json`. Trace
runtime, manifests and bridge verifier have independent provenance; their
current refresh is documented in [upstream-refresh.md](upstream-refresh.md).
The independent PoM oracle uses Keryx node commit
`feeeaad8313c4947d9e8b72f1b1dd3414532af57` (v1.6.9-PoM).
The native worker integration is described in [h15-native-worker.md](h15-native-worker.md).

The Rust protocol matrix in `ai-response-bridge/src/protocol_rules.rs`
supplies the native consensus gates.

| Rule | Mainnet | Testnet |
| --- | --- | --- |
| PoM v5, verifiable inference, prefix, audit, chain and seed binding | DAA 140115000 | DAA 1 |
| Attention/recurrent sequence openings | DAA 140115000 | DAA 1 |
| H18 model lineup, pads and decision trace rules | DAA 171205000 | DAA 3000 |
| Block task | Disabled | Disabled |

These are scheduled protocol gates, not a report of a live network's DAA.
Disabled rules remain disabled at `u64::MAX`. Unknown network IDs are refused.
The legacy worker refuses H15 at startup and when admitting a template. Its
legacy AI service also checks the era before inference, after inference,
before submission and on retries. A crossing refuses further incompatible
work and preserves journal state. The native CUDA tier-0 ABI9 route now uses
capability-based admission with complete trace/audit wiring; unsupported routes
retain these guards.

Private requests now support both official key schedules. Schedule 2 derives
a response key from the individual responder's ECDH secret, preventing other
request recipients from decrypting and reusing its answer. Schedule-1 requests
remain serviceable. The C++ bridge retains the original encrypted request;
Rust reopens it to derive the sealing key without exporting shared/root keys.
The changed C entry points carry `_v2` suffixes so an old bridge cannot silently
satisfy the new calling convention.

A miner checks its response signature, request/responder binding and exact
preservation of the ciphertext returned by the upstream sealing primitive.
Requester-side decryption uses the upstream tagged secret encoding: 32 bytes
for schedule 1, or `0x02` followed by a 32-byte seed for schedule 2. Requester
secrets are never part of a production miner's serving path. CPU tests separately
perform requester decryption of the signed responses and reject wrong keys,
recipients, request IDs, changed ciphertext and undersized buffers.

Targeted checks (use persistent temporary directories and isolated fixture data):

```sh
cargo test --locked --lib --bins --manifest-path ai-response-bridge/Cargo.toml
cargo test --locked --manifest-path ai-response-bridge/Cargo.toml -p keryx-inference
```

Build `nexus-ai-response-service-test` with gRPC enabled and CUDA disabled,
then run `tests/run_ai_response_service_test.py` with that binary, Cargo,
the bridge manifest, Cargo home/target directory and a private temporary test
root. Its public/private response, recovery and H15 crossing tests use mock
inference and loopback RPC/IPFS servers. They do not validate GPU execution,
chain acceptance, the complete ABI9 traced worker or the historical inference fault.


The native CUDA v5 increment and its independent oracle checks are described in
[pom-v5.md](pom-v5.md). Backend implementation and CPU proof validation do not
by itself remove the legacy-worker H15 refusal. The separately validated
native ABI9 route is documented in [h15-native-worker.md](h15-native-worker.md).

The isolated [ABI9 runtime candidate](abi9-runtime.md) now builds and passes
CPU ABI/export checks. The [ABI9 adapter and current trace formats](abi9-adapter.md) are now integrated
with native tier-0 CUDA worker persistence, sequence proofs and GPU validation.
The default CLI runtime remains ABI8; the ABI9 candidate is not packaged.

Latest audit recovery/attention changes and native worker scope: [upstream refresh](upstream-refresh.md). Runtime patch provenance remains independently pinned at c21c8737.


## H18 release comparison

| Reference | Pinned commit | Comparison range | Commits |
| --- | --- | --- | ---: |
| Keryx node v1.6.9-PoM | `feeeaad8313c4947d9e8b72f1b1dd3414532af57` | v1.6.8-PoM to v1.6.9-PoM | 60 |
| Keryx miner v0.6.4-PoM | `d1cf8b5d463a033d447b6ea3c458392801e80067` | v0.6.2-PoM to v0.6.4-PoM | 60 |
| SUPR v0.18.4 | `497d552f42d394e83928e1d687d16f21cd23b5f7` | v0.18.3 to v0.18.4 | 4 |

The miner's v0.6.3-PoM to v0.6.4-PoM range contains 2 commits. Counts include
merge commits and were measured from the pinned local histories.

| Change in the released upstream versions | Nexus integration |
| --- | --- |
| Mainnet H18 at DAA 171,205,000, eight possession anchors and new context pads | The C++ consensus code and Rust oracle select the lineup by job DAA. The Vulkan worker checks the model anchor on solo and Stratum jobs before dispatching PoM. |
| Tier 0 Kev-4B decision head, canonical answer commitments and seeded audit openings | The GGUF reader recognizes the new model geometry. The CUDA and Vulkan workers have an opt-in shadow capture check for an authenticated ABI16 runtime. The response service persists decision captures before submission and verifies the recovered signature and commitment after restart. Production dispatch and authoritative audit reconciliation are pending. |
| llama.cpp b12835, ABI16, new trace capture and replay formats | The native adapter requires an ABI16 port with CUDA and Vulkan parity. |
| Stratum uses job DAA for traces and captures model identity with the walk. Era changes free the previous GPU allocation and cannot roll back to the retired model. | Solo and Stratum job admission retire pre-H18 generations permanently on the first H18 job. The solo coordinator waits for retired lane tickets to drain. The primary CUDA resident PoM and native Vulkan PoM v5 paths retain the walk’s model and Merkle index through proof verification. Solo and pool submission check the proof’s job generation and model anchor. Live model swapping is pending. |
| Refusal handling is aligned between solo and Stratum. The node adds the tier reserve, reward changes and snapshot propagation. | The node owns consensus and reserve accounting. The pre-H18 pool dispatcher enforces trace, chain, attention and tier requirements. Native telemetry reports inference and audit replay activity. The pool dispatcher gives a same-model request up to 20 seconds to wait for an opening replay to yield at a pass boundary. The opening restarts from its durable capture and can yield twice. H18 serving is pending. |

The earlier H16 pad table is preserved for historical proofs. H17's peer
version floor, holder rewards and self-check scheduling are node-side. The
miner releases between H15 and H18 add Stratum TLS, audit relay, same-address
rig assignment, optimized walks and smaller-model fallback. Those are
independent of the H18 consensus anchor changes above.

The CPU integration establishes PoM geometry and verification against the
official node source. Live H18 compatibility depends on validated ABI16
decision responses, audit openings and model admission on the native worker. Native startup, live model switching, and CUDA and Vulkan proof and replay parity require hardware testing.


### SUPR v0.18.4 and native solo scope

The SUPR comparison includes 9 commits from v0.18.2 through v0.18.4.
[Release notes](https://github.com/ocminer/keryx-miner-supr/releases/tag/v0.18.4)

- Proofs retain the model that walked the nonce. Jobs from retired eras are
  refused and old VRAM is released before loading the next model.
- Stored answer traces are restored on connection. The stall supervisor
  distinguishes in-flight inference and audit opening work from a stalled miner.
  A same-model live request can interrupt a replay between engine passes. An
  opening can yield twice, and a request can wait up to 20 seconds for that card.
- The AMD trace ABI 4 changes recurrent FP16 rounding and adds Tier 2 on
  qualifying hardware. The vendor reports a remaining node-side Tier 2 audit
  issue. These release results do not qualify the local Radeon RX 570.
- The native Tier 0 solo worker requires the official Kev-4B decision head,
  request-bound prefix, attention and recurrent traces, decision commitment,
  and persisted openings bound to the node's audit seed. Pool integration
  remains deferred.

The native CUDA adapter has an explicit Kev-4B ABI16 mode. It admits the
pinned GGUF and upstream `attn-h18-tier0.bin`, normalizes the positional
leaves with request tokens and uses the node-verified sequence layout. The
manifest is materialized by `tools/prepare_assets.py` from the official miner
v0.6.4-PoM commit `d1cf8b5d463a033d447b6ea3c458392801e80067`. Its source
license notices are preserved under `vendor/keryx-trace-abi6`.
[Official H18 attention manifest](https://github.com/Keryx-Labs/keryx-miner/blob/d1cf8b5d463a033d447b6ea3c458392801e80067/assets/trace-manifests/attn-h18-tier0.bin)

The Rust verifier renders binary decision requests in a private pipe, with
the prefix derived from the request ID. The CUDA adapter assembles the canonical
KXDA answer. The response service accepts a native callback for a decision
and validates the answer commitment before sealing it inline. It requires the
existing durable trace and authoritative request admission callbacks before
it can submit an answer. The response service rechecks admission and the node’s
DAA deadline before signing and on every send attempt.

A historical isolated RTX 3070 Ti run produced 43 positions, 2,304 sequence roots and a
13-byte decision answer. The independent Rust verifier constructed and
accepted the decision audit piece from that capture. Three CPU proofs using
the authentic Kev GGUF and PoM tree also passed the node-pinned v5 oracle.
The CUDA and Vulkan shadow capture checks require `NEXUS_H18_KEV_SELF_TEST=1` with submission
and AI responses disabled. The live worker still needs to dispatch durable
H18 audit replay for decision, trace, residual, attention and recurrent pieces.
Software validation uses CPU, compiler and loopback fixtures. GPU execution and mainnet acceptance for the current worker builds require separate hardware validation.
