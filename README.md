<p align="center">
  <img src="docs/nexus-logo.svg" alt="Nexus Keryx Miner Logo" width="116" />
</p>

<h1 align="center">Nexus Keryx Miner (<code>nexus-keryx-miner</code>) — v0.0.5 (H18)</h1>

<p align="center">
  <strong>Native C++20 / CUDA / Vulkan Proof-of-Model Miner, Independent Rust Verifier &amp; Tauri v2 Desktop Control Surface for Keryx H18.</strong>
</p>

<p align="center">
  <a href="https://github.com/tonythewizard/nexus-keryx-miner/releases/latest"><img src="https://img.shields.io/github/v/release/tonythewizard/nexus-keryx-miner?color=orange" alt="Latest Release" /></a>
  <a href="https://github.com/tonythewizard/nexus-keryx-miner/actions/workflows/source-gates.yml"><img src="https://img.shields.io/github/actions/workflow/status/tonythewizard/nexus-keryx-miner/source-gates.yml?label=source%20gates" alt="Source Gates CI" /></a>
  <a href="https://github.com/tonythewizard/nexus-keryx-miner/actions/workflows/windows.yml"><img src="https://img.shields.io/github/actions/workflow/status/tonythewizard/nexus-keryx-miner/windows.yml?label=CLI%20builds" alt="Cross-Platform CLI Builds" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--only-blue.svg" alt="GPL-3.0-only License" /></a>
  <img src="https://img.shields.io/badge/Core-C%2B%2B20%20%7C%20CUDA%20%7C%20Vulkan%20%7C%20Rust-00599C.svg" alt="C++20 CUDA Vulkan Rust" />
  <img src="https://img.shields.io/badge/protocol-Keryx%20H18%20(v1.6.9%20%2F%20v0.6.4)-2ea44f.svg" alt="Keryx H18 Protocol" />
  <img src="https://img.shields.io/badge/platform-Linux%20x86--64%20%7C%20Windows%20x64-informational.svg" alt="Linux and Windows" />
</p>

<p align="center">
  <img src="docs/screenshots/hero-overview.png" alt="Nexus Keryx Miner desktop overview showing PoM hashrate, GPU telemetry, AI service status, and escrow monitoring" width="920" />
</p>

> **Experimental Source-First Miner:** Nexus is intended for developers and advanced operators compiling against their own authorized toolchains, model weights, Merkle trees, and wallet/escrow configuration. Models, sidecar trees, keys, and local installation state remain strictly outside Git. See [`docs/validation-scope.md`](docs/validation-scope.md) and [`docs/upstream-protocol-sync.md`](docs/upstream-protocol-sync.md) for exact verification boundaries.

---

### Why Nexus Keryx Miner?

Most Proof-of-Model setups split node mining, Stratum pool transport, verifiable inference tracing, escrow tracking, and GPU telemetry across unrelated scripts and terminal logs. **Nexus Keryx Miner** unifies a **native C++20 GPU solver (CUDA Driver API &amp; Vulkan)**, an **independent Rust consensus oracle &amp; signing bridge**, and a **Tauri v2 desktop control surface** around explicit cryptographic and operational trust boundaries.

#### 1. Keryx H18 Hardfork Alignment (`v1.6.9` / `v0.6.4` / `suprminer v0.18.4`)
- **Mainnet H18 Consensus &amp; 8-Tier Pad Schedule:** Synchronized with `keryx-node v1.6.9` (`feeeaad8`, mainnet H18 activation at DAA **`171,205,000`**) and `keryx-miner v0.6.4` (`d1cf8b5`), including the full 8-tier H18 lineup (*Kev-4B* Tier 0 through *DeepSeek-V4.1-Flash* Tier 7), historical and H18 pad schedules, and verified Tier 0 trace manifests (`h18-tier0`, `attn-h18-tier0`, `chain-h18-tier0`).
- **Zero-Duplication Contiguous CUDA PoM v5 Engine:** Performs name-matched canonical tensor gathering (`plan_canonical_gather`) against the resident ABI 16 `libkeryx-llama` weight blob, filling host-resident holes (such as `token_embd.weight`) in place with **zero extra weight allocations**, unlocking the contiguous **`v5_lockstep2` (6 KiB smem)** CUDA walk kernel.
- **Monotonic Era Admission &amp; Walk-Bound Snapshots:** Enforces monotonic DAA era progression so late pre-H18 jobs cannot regress the active era, drains retired lanes before era transitions, and binds an immutable [`WalkModelSnapshot`](include/keryx/nexus/walk_model_snapshot.hpp) (model ID, Merkle root, chunk count, pad spec, generation) to every walk through proof verification and submission.

#### 2. Independent Rust Verification &amp; Verifiable AI Service
- **Independent Rust Consensus Oracle ([`oracle-rust/`](oracle-rust/)):** Validates canonical PoM v4/v5 proofs, dense and compressed attention openings (`AttnOpening` &amp; `CompAttnOpening`), FP16 recurrent block scale rounding, wide output phase budgets, and H18 decision commitments independently of the GPU search path.
- **Verifiable Inference Bridge ([`ai-response-bridge/`](ai-response-bridge/)):** Handles authorized Schnorr response signing, trace persistence, deterministic restart recovery, deadline/admission rechecks immediately before signing and send, and extended system prompt &amp; untraced DeepSeek V4.1 formatting.
- **Live-Request Priority &amp; Replay Yielding:** Implements `suprminer v0.18.4` (`03e6a69`) safe-boundary opening replay preemption ([`replay_boundary.hpp`](include/keryx/nexus/replay_boundary.hpp)) — allowing same-model live pool requests to preempt active audit opening replays (capped at 2 yields, 20 s wait budget) while reporting explicit `inference` / `audit_replay` telemetry without false stall warnings.

#### 3. Standalone Stratum v4 Pool &amp; Decentralized Solo Workflows
- **Standalone Stratum v4 Pool Mining (Zero Node / Zero IPFS):** Connects directly to H18-compatible Stratum pools (**Suprnova**, **KeryxPool**, **Communist Pool**, **Nodvexa**, **Cryo Pool**) with multi-pool failover, job-DAA capability negotiation, durable share receipt journaling, and aligned solo/pool AI refusal policy.
- **Decentralized Solo Node Mining (Local `keryxd` gRPC):** Streams live block templates over gRPC (`127.0.0.1:22110`), verifies every winning proof against the independent Rust oracle before submission, and separates RPC acknowledgment, DAG observation, and chain selection states.
- **Escrow, Wallet &amp; Local Control Surface:** Protected wallet/delegation validation (never a seed manager), read-only escrow UTXO/strike monitoring, 2-decimal power efficiency telemetry (`kH/W`, `MH/W`), optional authenticated loopback Agent API &amp; MCP diagnostics, and a 9-page Tauri v2 desktop UI.

---

### Hardware &amp; Backend Support Matrix

| Architecture / Vendor | Backend | Target Hardware | Scope &amp; Capabilities |
| :--- | :--- | :--- | :--- |
| **NVIDIA GeForce RTX** | CUDA Driver API (`SM 8.6 / 8.9 / 12.0`) | RTX 30 (Ampere), RTX 40 (Ada), RTX 50 | Contiguous resident `v5_lockstep2` CUDA solver, zero-dup canonical gather, ABI 16 `Kev-4B` H18 PoM &amp; self-test, Solo gRPC &amp; Stratum v4 pool |
| **AMD Radeon** | Vulkan runtime ([`tools/runtime-vulkan/`](tools/runtime-vulkan/)) via `nexus-live-vulkan-worker` | RX 7000 (RDNA3); RDNA1/2/4 by capability | Resident Vulkan PoM v5 walk, OPoI challenge inference, traced pool AI (`--enable-ai-response`). See [`docs/vulkan-runtime.md`](docs/vulkan-runtime.md) |
| **AMD Radeon (Research)** | Vulkan 1.3 / Buffer Device Address (BDA) | RX 400 / RX 500 (Polaris) | Experimental JIT/BDA SPIR-V walk paths ([`experiments/vulkan_jit/`](experiments/vulkan_jit/)) |
| **Host / Oracle &amp; Bridge** | Rust &amp; C++20 | Linux x86-64, Windows x64 | Independent proof oracle, H18 decision/opening codecs, deterministic CTest/Rust/Python test suites |

---

### Screenshots

*Screenshots are captured from a local development session with wallet identifiers, key paths, and balances obscured; values shown are illustrative only.*

| Overview &amp; Live PoM Telemetry | Per-GPU Monitoring &amp; Controls |
| :---: | :---: |
| <img src="docs/screenshots/01-overview.png" alt="Overview page with PoM hashrate, chain job, and recent activity" width="460" /> | <img src="docs/screenshots/02-gpu.png" alt="GPU page with per-device metrics, utilization, power, and VRAM" width="460" /> |
| *Landing view separating PoM hashrate, eligible nonces, job invalidations, proof verification, and staged block submission status.* | *Per-GPU telemetry cards covering backend, clocks, temperature, power draw, VRAM, kernel latency, and independent device controls.* |

| AI Service &amp; Verifiable Inference | Escrow &amp; Strike Monitoring |
| :---: | :---: |
| <img src="docs/screenshots/03-ai-service.png" alt="AI Service page showing model readiness, request lifecycle, and pause state" width="460" /> | <img src="docs/screenshots/04-escrow.png" alt="Escrow page tracking delegation validity, UTXOs, strikes, and claims" width="460" /> |
| *Tracks configured model readiness, AI request lifecycle (received, assigned, sent, confirmed), deadlines, and PoM preemption activity.* | *Monitors delegation status, mature UTXOs, claim eligibility, strike counts, and settlement states without conflating RPC acks with finality.* |

| Filtered Operational Log | Wallet &amp; Authorization Status |
| :---: | :---: |
| <img src="docs/screenshots/05-log.png" alt="Log page with category filters for AI, submission, job, and error events" width="460" /> | <img src="docs/screenshots/06-wallet.png" alt="Wallet page showing authorization, delegation validation, and status" width="460" /> |
| *Structured event stream filterable by AI, submission, job, and error categories for live diagnostics.* | *Read-only wallet authorization, delegation certificate validation, and payout status (private keys remain strictly external).* |

| Development API / MCP &amp; Setup | Miner &amp; Desktop Controls |
| :---: | :---: |
| <img src="docs/screenshots/07-development.png" alt="Development page showing local Agent API and MCP diagnostics status" width="460" /> | <img src="docs/screenshots/08-setup.png" alt="Setup page with version, node connection, GPU identity, and configuration checks" width="460" /> |
| *Optional authenticated local Agent API and read-only MCP diagnostics with isolated worktree proposals.* | *First-run configuration checks for node sync, escrow key selection, delegation certificate, and GPU capability refresh.* |

<p align="center">
  <img src="docs/screenshots/09-controls.png" alt="Controls page with explicit miner stop/restart actions and desktop UI preferences" width="460" /><br />
  <em>Explicit miner stop/restart confirmation controls and desktop presentation preferences.</em>
</p>

---

### Architecture &amp; Core Components

```text
  [ Local keryxd gRPC / Stratum v4 Pool ]
                    │
                    ▼
  [ Monotonic Era Admission & Job Lease Queue ] ──► [ WalkModelSnapshot (Model + Root + Pad) ]
                    │                                               │
                    ▼                                               ▼
  [ CUDA Resident v5_lockstep2 / Vulkan Worker ] ◄──(Preempt / Yield)── [ AI Service & Opening Replay ]
                    │                                                               │
                    ▼                                                               ▼
  [ Independent Rust Oracle (oracle-rust) ]                         [ Signed Bridge (ai-response-bridge) ]
                    │                                                               │
                    ▼                                                               ▼
  [ Durable Submission Ledger → Block / Share Submit ]              [ Local IPFS / Pool AI / Tauri v2 UI ]
```

| Component | Path | Responsibility |
| :--- | :--- | :--- |
| **Native Miner &amp; Consensus** | [`src/model/`](src/model/), [`consensus/`](consensus/) | C++20 job scheduling, H18 PoM v4/v5 consensus, contiguous CUDA resident solver, witness construction, and walk-bound snapshots. |
| **Network &amp; Stratum v4** | [`src/network/`](src/network/), [`include/keryx/nexus/`](include/keryx/nexus/) | Solo gRPC client, Stratum v4 multi-pool failover, durable submission ledgers, AI response service, and `OpeningReplayBoundary` yielding. |
| **Vulkan Runtime** | [`src/gpu/`](src/gpu/), [`tools/runtime-vulkan/`](tools/runtime-vulkan/) | Cross-vendor AMD Vulkan resident PoM v5 walk engine and experimental BDA/JIT SPIR-V paths. |
| **Independent Proof Oracle** | [`oracle-rust/`](oracle-rust/) | Independent Rust verifier pinned to `keryx-node v1.6.9` (`feeeaad8`) covering PoM v5, attention/compressed openings, residual &amp; recurrent proofs. |
| **Signing &amp; Trace Bridge** | [`ai-response-bridge/`](ai-response-bridge/) | Rust bridge for Schnorr response signing, H18 protocol rules, trace manifest verification, durable audit store, and recovery. |
| **Desktop &amp; Local Services** | [`nexus-ui-desktop/`](nexus-ui-desktop/), [`scripts/`](scripts/) | Tauri v2 desktop shell, Python telemetry presenter, wallet/escrow status readers, pool/mode manager, and optional Agent API/MCP. |
| **Assets, Docs &amp; Gates** | [`tools/`](tools/), [`docs/`](docs/), [`.github/workflows/`](.github/workflows/) | Verified hex-encoded trace manifests, upstream sync docs, privacy/Gitleaks security gate ([`tools/security_gate.py`](tools/security_gate.py)), and CI builds. |

---

### Quick Start &amp; Building from Source

#### Prebuilt CLI Previews
Automated Linux x86-64 and Windows x64 (MSVC, no WSL) CLI preview archives with SHA-256 checksums are built by the [CLI workflow](.github/workflows/windows.yml) and published on [**GitHub Releases**](https://github.com/tonythewizard/nexus-keryx-miner/releases). See [`docs/windows.md`](docs/windows.md) for Windows setup and verification details.

#### Offline CPU Build &amp; Verification (Linux)
A deterministic, offline starting point that builds CPU consensus/network targets and runs tests without touching GPUs, wallets, or live networks (see [`devkit.md`](devkit.md) for full CUDA, gRPC, Vulkan, and Rust prerequisites):

```bash
mkdir -p .local/tmp
export TMPDIR="$PWD/.local/tmp" TMP="$PWD/.local/tmp" TEMP="$PWD/.local/tmp"
export PYTHONDONTWRITEBYTECODE=1

# 1. Decode and verify pinned trace manifests & source assets
python3 tools/prepare_assets.py

# 2. Configure & build offline CPU suite
cmake -S . -B .local/tmp/cpu -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DNEXUS_ENABLE_GRPC=OFF \
  -DNEXUS_ENABLE_CUDA=OFF \
  -DNEXUS_ENABLE_VULKAN_JIT=OFF
cmake --build .local/tmp/cpu --parallel 4
ctest --test-dir .local/tmp/cpu --output-on-failure
```

#### Full CUDA + gRPC + Rust Oracle Build (Linux)
```bash
# Build independent Rust H18 oracle & verify bridge tests
cargo build --release --locked --manifest-path oracle-rust/Cargo.toml
cargo test --locked --manifest-path ai-response-bridge/Cargo.toml

# Configure & build CUDA + gRPC workers
cmake -S . -B .local/tmp/h18-grpc -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DNEXUS_ENABLE_GRPC=ON \
  -DNEXUS_ENABLE_CUDA=ON \
  -DNEXUS_RUST_ORACLE="$PWD/oracle-rust/target/release/nexus-m21-oracle"
cmake --build .local/tmp/h18-grpc --parallel 4

# Run privacy & secret publication gate before staging/committing
python3 tools/security_gate.py
```

---

### Security, Scope &amp; Upstream Acknowledgments

- **Security &amp; Hygiene:** Never commit model weights, wallet keys, delegation certificates, GPU UUIDs, or runtime logs. Read [`SECURITY.md`](SECURITY.md) before reporting vulnerabilities and [`devkit.md`](devkit.md) before modifying source files.
- **Validation Scope:** See [`docs/validation-scope.md`](docs/validation-scope.md), [`docs/upstream-protocol-sync.md`](docs/upstream-protocol-sync.md), [`docs/pool-compatibility.md`](docs/pool-compatibility.md), and [`docs/release-0.0.5.md`](docs/release-0.0.5.md) for exact protocol pins and per-backend validation limits.
- **Upstream Ecosystem Citations:** Built upon protocols, specifications, and reference implementations from:
  - **[Keryx-Labs/keryx-node](https://github.com/Keryx-Labs/keryx-node):** H18 consensus parameters (`v1.6.9`), PoM v5 pad schedules, and verifiable inference verification.
  - **[Keryx-Labs/keryx-miner](https://github.com/Keryx-Labs/keryx-miner):** Reference miner (`v0.6.4`), Stratum verifiable inference tracing, compressed attention phase handling, canonical tensor gather, and trace manifests.
  - **[ocminer / keryx-miner-supr](https://github.com/ocminer/keryx-miner-supr) ([Suprnova](https://suprnova.cc)):** Stratum v4 pool protocol, `v0.18.4` live-request replay preemption, and community pool infrastructure.
  - **[shmutalov / keryx-miner-rdna3](https://github.com/shmutalov/keryx-miner-rdna3):** AMD RDNA3 Vulkan PoM walk and in-process Vulkan llama.cpp runtime (`vendor/keryx-miner-rdna3`).
  - **Community Mining Pools:** Stratum v4 interoperability testing with **[Suprnova](https://suprnova.cc)**, **[KeryxPool](https://keryxpool.com)**, and community operators.

---

### License

Nexus's original contributions are licensed under the **GNU General Public License v3.0 only (`GPL-3.0-only`)** — see [`LICENSE`](LICENSE). Imported upstream components retain their original licenses and notices as documented in [`THIRD_PARTY.md`](THIRD_PARTY.md). External model weights, GPU toolkits, and runtime libraries are not relicensed here.
