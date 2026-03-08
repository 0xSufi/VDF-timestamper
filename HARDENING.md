# Production Hardening Roadmap

## Context

The VDF timestamper is a working prototype that correctly composes VDF ordering + Nova IVC proofs + erasure-coded DA + encrypted submissions. Each component needs hardening before production use. This roadmap is ordered by impact and feasibility — each phase builds on the previous.

---

## Phase 1: Crash Safety + Observability (Foundation)

**Why first**: Without crash safety, everything else is built on sand. Without observability, you can't diagnose production issues.

### 1a. Write-Ahead Log — prevent data loss on crash

Currently a crash between `prove_step` and disk persist loses the step. Fix with `sled` (embedded DB with built-in WAL).

- **Crate**: `sled = "0.34"`
- **Change**: Replace `chain_state.json` + `steps.jsonl` with sled trees
- **Files**: `src/persist.rs` (rewrite), `src/main.rs` (recovery flow)
- **Pattern**: Write step record + chain state atomically in one sled transaction before updating in-memory state. On crash recovery, sled replays its WAL automatically.

### 1b. Structured logging + metrics

- **Crates**: `tracing = "0.1"`, `prometheus = "0.13"`
- **Files**: `src/main.rs`, `src/prover.rs`, `src/api.rs`
- **Add**: `/metrics` endpoint exposing Prometheus gauges/counters
- **Key metrics**: `vdf_step_duration_seconds`, `blob_queue_length`, `proof_verification_failures`, `da_chunks_encoded`
- **Replace** all `println!` with `tracing::info!` / `tracing::debug!`

---

## Phase 2: VDF Difficulty + Rate Limiting (Security)

**Why second**: The VDF delay is the core security parameter. Rate limiting prevents abuse.

### 2a. Scale VDF iterations

Increase `ITERS_PER_STEP` from 1024 to a meaningful delay.

- **Target**: 10,000–100,000 iterations per step (~100ms–1s proving time)
- **File**: `src/prover.rs` (`ITERS_PER_STEP` constant)
- **Constraint**: Nova proof time scales linearly with circuit size. At 100k iterations (~800k constraints), proving takes ~200ms. At 10^6 it's ~2-3 seconds — approaching impractical for real-time.
- **Do NOT exceed 10^5** without restructuring the circuit (batch constraint folding or SuperNova).
- **Benchmark**: Run `cargo bench` at each target to validate latency.

### 2b. Rate limiting

- **Crate**: `tower-governor = "0.4"`
- **File**: `src/api.rs` (middleware layer)
- **Design**: Per-IP token bucket — 100 blobs/minute default. Optional API key bypass for known sequencers.
- **Optional**: Add hashcash PoW puzzle per submission (difficulty 16-bit = ~2ms client work) using `sha2` (already a dependency).

---

## Phase 3: DA Validity with KZG Commitments (Integrity)

**Why third**: Without KZG, the erasure coding is fakeable. This is the biggest cryptographic gap.

### 3a. Add KZG polynomial commitments to DA chunks

Currently the server could produce chunks that pass individual merkle verification but don't form a valid RS codeword. KZG commitments make this impossible.

- **Crates**: `ark-poly-commit = "0.4"`, `ark-bls12-381 = "0.4"`, `ark-poly = "0.4"`, `ark-ff = "0.4"`
- **Trusted setup**: Required for KZG. Reuse Ethereum's Powers of Tau ceremony (publicly available for BLS12-381), or run a small ceremony. One-time cost.
- **Files**: `src/erasure.rs` (add KZG commit alongside RS encoding), `src/types.rs` (add commitment + proof fields to StepRecord)
- **Pattern**:
  1. RS-encode data into chunks (existing)
  2. Interpret chunks as polynomial evaluations: P(i) = chunk_i
  3. KZG commit to P → produces a single group element (48 bytes on BLS12-381)
  4. Per-chunk KZG opening proof (48 bytes each)
  5. Verifier checks: chunk value matches polynomial commitment at position i
- **API change**: `/step/{n}/chunk/{i}` response includes KZG proof alongside merkle proof. Verifier needs the trusted setup parameters (public, ~few MB).

---

## Phase 4: True Timelock Encryption (Censorship Resistance)

**Why fourth**: Current encrypted submission is voluntary reveal. True timelock makes decryption automatic and enforced by time.

### 4a. Integrate tlock via drand beacon

Replace AES-GCM voluntary encryption with timelock encryption where the decryption key is derived from a future drand beacon round.

- **Crates**: `tlock-rs = "0.2"` (timelock encryption), `drand-rs = "0.3"` (beacon client)
- **How it works**:
  1. Submitter encrypts blob to future drand round R (e.g., R = current_round + 10, ~130 seconds ahead)
  2. Server receives opaque ciphertext — can't decrypt before round R
  3. When drand emits round R's signature (BLS threshold signature from League of Entropy), anyone can decrypt
  4. The VDF step that committed the blob has already locked its ordering
- **Files**: `src/crypto.rs` (add tlock encrypt/decrypt), `src/types.rs` (add `tlock_round` field), `src/api.rs` (modify `/blob/encrypted`), `src/main.rs` (background task to poll drand and auto-decrypt)
- **Key difference from current**: No key management needed. Decryption key is publicly derived from drand beacon output. Fully automatic.
- **Dependency**: Requires network access to drand nodes (api.drand.sh). Mainnet has ~13-second round time. Audited by Kudelski Security.

---

## Phase 5: P2P Replication (Decentralization)

**Why fifth**: Single server is a single point of failure. P2P distributes step records and DA chunks.

### 5a. Gossip network for step propagation

- **Crate**: `libp2p = "0.54"` (with gossipsub feature)
- **Architecture**:
  - Each node runs a libp2p peer with Gossipsub behavior
  - Topics: `/vdf/steps/v1` (step records), `/vdf/chunks/v1` (DA chunks)
  - Mesh size D=8 peers per topic
  - New step → gossip to mesh → peers verify merkle root + VDF state → store
- **Files**: `src/p2p.rs` (new), `src/main.rs` (spawn P2P task alongside step loop)
- **Step record verification by peers**: Each peer independently checks that the step's VDF state chains from the previous step. No proof replay needed — just verify x_n, y_n are consistent.
- **Note**: At this phase, ONE node still produces steps (the VDF prover). Other nodes are read replicas that verify and serve DA chunks.

### 5b. Multi-validator with threshold signing (future)

Full decentralization of step production. Multiple validators produce VDF steps.

- **Crate**: `threshold-bls` or `frost-secp256k1`
- **Design**: K-of-N threshold BLS signature on each step. Validators independently compute VDF, threshold-sign the result.
- **Complexity**: High. Requires key ceremony, coordination protocol, view change on leader failure.
- **Recommendation**: Only pursue after Phase 5a is stable. For the timestamping use case, a single honest prover with P2P read replicas is sufficient — the VDF chain itself is the proof, not the prover's identity.

---

## Phase Summary

| Phase | Component | Key Crate | Effort | Impact |
|-------|-----------|-----------|--------|--------|
| 1a | Crash safety (WAL) | sled | Small | Critical |
| 1b | Observability | tracing, prometheus | Small | High |
| 2a | VDF difficulty | (config change) | Trivial | High |
| 2b | Rate limiting | tower-governor | Small | Medium |
| 3 | KZG DA validity | ark-poly-commit | Medium | Critical |
| 4 | Timelock encryption | tlock-rs, drand-rs | Medium | High |
| 5a | P2P replication | libp2p | Large | High |
| 5b | Multi-validator | threshold-bls | Very Large | Medium |

Phases 1-2 are implementable now with the current codebase. Phase 3 requires arkworks integration (different curve from Pallas — BLS12-381 for KZG). Phases 4-5 add external network dependencies.

---

## What This Roadmap Does NOT Cover

- **Coin model / nullifier set** — that's the PoUS v3 currency layer, separate from timestamper hardening
- **Formal security audit** — needed before production but out of scope for code changes
- **Hardware acceleration** — FPGA/ASIC for VDF, GPU for Nova MSMs. Important for throughput but not for correctness
- **Geographic distribution** — choosing node locations, latency optimization. Operational concern.
