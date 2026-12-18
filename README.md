# VDF Timestamper

A cryptographic timestamping service that provides blockchain-equivalent ordering guarantees using a single untrusted server. Combines Verifiable Delay Functions (VDF), Nova IVC recursive proofs, KZG polynomial commitments, and Reed-Solomon erasure coding to achieve provable ordering, censorship resistance, data availability, and non-equivocation — without consensus or mining.

## How It Works

```
Client                          Server
  |                               |
  |-- POST /blob (encrypted) --→  |
  |                               |-- queue blob (saved to disk before accepting)
  |                               |
  |                         [every STEP_INTERVAL seconds]
  |                               |
  |                               |     (skipped if no blobs are queued)
  |                               |-- compute Merkle root of queued blobs
  |                               |-- erasure-code the batch with KZG commitments
  |                               |     (Reed-Solomon 8+8 if it's over ~31 KB)
  |                               |-- run MinRoot VDF (x^{1/5} permutation, N iterations)
  |                               |-- fold into Nova IVC proof (recursive SNARK)
  |                               |-- persist atomically via sled WAL
  |                               |
  |←-- GET /step/{n} -------------|
  |←-- GET /verify ---------------|  (verify full proof chain)
  |←-- GET /proof/export ---------|  (download compressed proof ~11 KB + VK ~4.6 MB)
```

Each VDF step chains from the previous one. The VDF's sequential nature proves elapsed time (no parallel speedup), the Nova proof proves every step was computed correctly, and KZG commitments prove each erasure-coded chunk belongs to the committed polynomial.

## Security Properties

| Property | Mechanism | Hardness Assumption |
|----------|-----------|---------------------|
| **Ordering Integrity** | VDF chain + Nova IVC | DLP on BN254 + MinRoot sequential hardness |
| **Censorship Resistance** | AES-256-GCM + tlock encryption | IND-CCA2 of AES-GCM + IBE (drand beacon) |
| **Provable Lateness** | MinRoot VDF (x^{1/5} on F_p) | Sequential hardness conjecture |
| **Data Availability** | RS 8+8 + KZG on BLS12-381 | Information-theoretic (RS) + q-SDH (KZG) |
| **Non-Equivocation** | Deterministic VDF output | MinRoot is a permutation (gcd(5,p-1)=1) |
| **Self-Verifiable Proofs** | Nova IVC + Mercury/ppsnark compression | Nova soundness (Kothapalli et al. 2022) |

The empirical security validation suite (`formal_verify`) tests all 6 properties with 37 tests totaling >1M trials.

## Building

```bash
cargo build --release
```

Binaries produced:
- `vdf-timestamper` — production server
- `sequencer` — demo client
- `adversarial_sim` — adversarial security simulation
- `formal_verify` — empirical security validation suite (37 tests, 6 properties)

## Running the Server

```bash
# Default: port 3333, 10s step interval, 100 blobs/min rate limit
./target/release/vdf-timestamper

# Custom configuration via environment variables
STEP_INTERVAL=5 RATE_LIMIT=200 VDF_ITERS=1024 ./target/release/vdf-timestamper
```

| Option | Default | Description |
|--------|---------|-------------|
| `--http-port` | `3333` | HTTP API port |
| `--data-path` | `data` | Data directory |
| `--p2p-port` | `0` | P2P listen port (`0` disables P2P) |
| `--bootstrap-peers` | none | Comma-separated peer multiaddrs to dial |
| `--node-name` | random | Human-readable node name |
| `--settlement-delay` | `6` | Steps a chain must build on a blob before it settles by age |

Accepted blobs are saved to disk before the API responds, so they survive a crash. On restart the server replays its saved chain, which takes longer as the chain grows. If the saved chain can't be replayed, the server exits without changing it: restore the data directory from a backup, or use a different `--data-path` to start a new chain.

At startup the server raises its open-file limit as far as the system allows, up to 65,536, and logs the result. HTTP clients can hold up to a quarter of it and P2P peers up to an eighth, leaving the rest for the database. Further connections wait until one closes, and HTTP connections idle for 60 seconds are closed. One address can hold at most an eighth of the HTTP connections, and any more from it are closed at once. Connections from the same machine are exempt, so this doesn't apply to clients behind a reverse proxy running there.

## Running Multiple Nodes

Each node runs its own VDF chain and shares blobs and steps with its peers over libp2p gossip. Peers on the same local network find each other through mDNS; others need `--bootstrap-peers`.

```bash
# Node A
./target/release/vdf-timestamper --http-port 3333 --p2p-port 4001 --node-name a --data-path data-a

# Node B, on another machine or the same one
./target/release/vdf-timestamper --http-port 3334 --p2p-port 4002 --node-name b --data-path data-b \
  --bootstrap-peers /ip4/127.0.0.1/tcp/4001
```

A node that joins late, restarts, or misses a message asks its peers for the steps it lacks: when they connect, when it notices a gap, and every 30 seconds. Each node serves only its own chain, so following a chain needs a direct connection to the node that produces it.

A node re-runs the VDF of every step it receives, and only accepts steps with 512 to 8192 iterations, so keep `VDF_ITERS` in that range when using P2P.

A blob is **settled** once it appears in a strict majority of known chains (at least two), or once a chain that holds it has built more than `--settlement-delay` steps on top of it. Settled blobs get a global position, ordered by earliest step and then by hash. See `/settlement/status` and `/p2p/status`.

## API

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/blob` | POST | Submit plaintext blob |
| `/blob/encrypted` | POST | Submit AES-256-GCM encrypted blob (voluntary reveal) |
| `/blob/timelock` | POST | Submit tlock-encrypted blob (auto-reveal via drand beacon) |
| `/reveal` | POST | Reveal encryption key for an encrypted blob |
| `/status` | GET | Current chain state |
| `/step/{n}` | GET | Step details and blobs |
| `/verify` | GET | Verify full Nova proof chain |
| `/proof/export` | GET | Download compressed proof + verifier key |
| `/step/{n}/chunk/{i}` | GET | DA chunk with Merkle + KZG proofs |
| `/metrics` | GET | Prometheus metrics |
| `/settlement/status` | GET | Blob settlement across all known chains |
| `/p2p/status` | GET | P2P peers and gossip counters |

## Submitting Blobs

```bash
# Plaintext
curl -X POST http://localhost:3333/blob \
  -H 'Content-Type: application/json' \
  -d '{"sequencer_id": "seq-1", "data": "hello world"}'

# Using the demo client, which sends generated text blobs
./target/release/sequencer --count 5
./target/release/sequencer --count 5 --encrypt    # saves keys to keys_<id>.jsonl for /reveal
./target/release/sequencer --count 5 --timelock --timelock-delay 10
```

## Verification

Any node can independently verify the entire proof chain:

```bash
# Verify on the server
curl http://localhost:3333/verify

# Export proof for offline verification (~11 KB proof + ~4.6 MB verifier key)
curl http://localhost:3333/proof/export -o proof.json
```

The compressed proof size and verifier key size are constant regardless of how many VDF steps have been computed (Mercury/ppsnark compression).

## Running the Tests

```bash
cargo test --release --lib -- --skip drand            # no network needed
cargo test --release --test tlock_drand_integration   # uses the live drand network
```

## Running the Security Validation

```bash
# Full suite (37 tests, ~15-20 min)
./target/release/formal_verify

# Custom trials and reproducible seed
./target/release/formal_verify --trials 500 --seed 0000000000000000000000000000000000000000000000000000000000000000

# JSON output
./target/release/formal_verify --json
```

The suite tests 6 security properties (P1-P6) with empirical, statistical, and negative tests. Statistical tests use alpha=0.01 (99% confidence). All tests are deterministically reproducible via `--seed`.

## Architecture

```
src/
├── main.rs          Server: step loop, P2P event loop, startup and recovery
├── api.rs           Axum REST endpoints (12 routes)
├── circuit.rs       MinRoot VDF step circuit (generic over Nova Group)
├── prover.rs        Nova IVC on BN256/Grumpkin + Mercury/ppsnark compression
├── persist.rs       sled storage: blob queue, atomic step writes, crash recovery
├── kzg_da.rs        KZG10 polynomial commitments on BLS12-381
├── erasure.rs       Reed-Solomon 8+8 erasure coding (for batches too large for KZG)
├── timelock.rs      drand quicknet client, tlock encrypt/decrypt, auto-decrypt loop
├── p2p.rs           libp2p gossip network
├── sync.rs          Catch-up: fetching and verifying missed steps from peers
├── settlement.rs    Remote chain tracking and global blob ordering
├── crypto.rs        AES-256-GCM encrypt/decrypt
├── merkle.rs        SHA-256 Merkle tree with inclusion proofs
├── types.rs         Shared types (Blob, StepRecord, API types)
├── metrics.rs       Prometheus counters and gauges
├── rate_limit.rs    Per-IP sliding window (configurable, default 100/min)
└── bin/
    ├── sequencer.rs       Demo client (plaintext/encrypted/timelock modes)
    ├── adversarial_sim.rs Security simulation (5 attack types, 50 honest + 5 adversaries)
    └── formal_verify.rs   Empirical security validation (37 tests, 6 properties)
```

## Known Limitations

- **KZG trusted setup** uses insecure seed `[42u8; 32]` — binding property is voided against trapdoor holders. Production requires a real ceremony or transparent scheme (e.g., FRI).
- **Nova setup** uses `test-utils` feature — not production parameters. Needs real Powers of Tau files.
- **VDF iterations** default to 1024 (~20ms) — production should use 100K+ for meaningful delay.
- **Single drand endpoint** (`api.drand.sh`) with no failover.
- **Not a clock.** The chain proves ordering and computation, not wall-clock time: it doesn't advance while no blobs are queued, and timestamps are the server's own.
- **The exported proof doesn't identify the data.** Merkle roots are private inputs to the proof, so checking which blobs it covers also needs the step records.
- **Equivocation isn't prevented.** Different data gives a different chain, but nothing stops one operator from running two chains.
- **KZG chunks can be verified but not yet reconstructed.** Reconstruction is only implemented for Reed-Solomon, and the server has no endpoint for it.
- **Settlement is each node's own view.** It depends on which chains the node knows, so two nodes can disagree, and a blob settled by majority can go back to pending when another chain joins. Global positions aren't final either: they follow step numbers, which are unrelated between chains, so a new chain's blobs are placed among the oldest.

## References

- Khovratovich et al. 2022 — MinRoot VDF
- Kothapalli et al. 2022 — Nova: Recursive Zero-Knowledge Arguments from Folding Schemes
- Kate, Zaverucha, Goldberg 2010 — KZG Polynomial Commitments
- McGrew, Viega 2004 — AES-GCM
- Boneh, Franklin 2001 — Identity-Based Encryption (tlock/drand)
- NIST SP 800-22 — Statistical Test Suite for Random Number Generators
