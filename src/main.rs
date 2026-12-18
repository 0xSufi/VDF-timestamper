mod api;
mod circuit;
mod conn_limit;
mod crypto;
mod erasure;
mod kzg_da;
mod merkle;
mod metrics;
mod p2p;
mod persist;
mod prover;
mod rate_limit;
mod settlement;
mod sync;
mod timelock;
mod types;

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tracing::{error, info, warn};

use api::AppState;
use axum::serve::ListenerExt;
use conn_limit::{LimitedListener, HTTP_IDLE_TIMEOUT};
use p2p::{P2pCommand, P2pConfig, P2pEvent, P2pStats};
use persist::{DataDir, QueuedBlob};
use prover::ProverState;
use settlement::{RemoteChain, SettlementEngine};
use sync::{ChainTip, SyncEvent};
use types::{Blob, GossipBlob, GossipStep, StepRecord};

use clap::Parser;

/// Maximum serialized blob data in one step; the rest of the queue goes into the next step.
/// Keeps every step small enough to send to peers that are catching up.
const MAX_STEP_BYTES: usize = 4 * 1024 * 1024;

/// Maximum steps a single peer can send per minute before rate limiting.
const PEER_STEPS_PER_MINUTE: usize = 30;

#[derive(Parser)]
#[command(name = "vdf-timestamper", about = "VDF timestamping server with P2P gossip")]
struct Args {
    /// HTTP API port
    #[arg(long, default_value = "3333")]
    http_port: u16,

    /// P2P listen port (enables gossip network). 0 = disabled.
    #[arg(long, default_value = "0")]
    p2p_port: u16,

    /// Bootstrap peer multiaddrs (comma-separated)
    #[arg(long, default_value = "")]
    bootstrap_peers: String,

    /// Human-readable node name
    #[arg(long, default_value = "")]
    node_name: String,

    /// Settlement delay K (steps before age-based settlement)
    #[arg(long, default_value = "6")]
    settlement_delay: usize,

    /// Data directory path
    #[arg(long, default_value = "data")]
    data_path: String,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();
    let args = Args::parse();

    info!("=== VDF Timestamping Server ===");

    let (open_files, limits) = conn_limit::raise_open_file_limit();
    info!(
        open_files,
        max_http_connections = limits.http,
        max_http_connections_per_ip = limits.http_per_ip,
        max_p2p_connections = limits.p2p,
        "Open-file limit"
    );

    let data = match DataDir::open(&args.data_path) {
        Ok(data) => data,
        Err(e) => {
            eprintln!("FATAL: {e}");
            std::process::exit(1);
        }
    };

    // Recover from disk, or start fresh if nothing was saved. Never start a new
    // chain over saved data that failed to recover: that would destroy it.
    let (prover, recovered_records) = match ProverState::recover(&data) {
        Ok(Some((p, recs))) => (p, recs),
        Err(e) => {
            error!(
                error = %e,
                data_path = %args.data_path,
                "Saved chain could not be recovered, refusing to start. Nothing was overwritten. \
                 Restore this directory from a backup, or use a different --data-path to start a new chain."
            );
            std::process::exit(1);
        }
        Ok(None) => {
            info!("Starting fresh chain");
            let p = ProverState::setup();
            data.save_chain_state(&p.chain_state())
                .expect("failed to save initial state");
            (p, vec![])
        }
    };

    // Blobs accepted before the last shutdown or crash but not yet committed
    let queued_blobs = match data.load_queue() {
        Ok(q) => q,
        Err(e) => {
            error!(error = %e, data_path = %args.data_path, "Failed to load queued blobs, refusing to start");
            std::process::exit(1);
        }
    };
    if !queued_blobs.is_empty() {
        info!(count = queued_blobs.len(), "Recovered queued blobs");
    }
    metrics::BLOB_QUEUE_LENGTH.set(queued_blobs.len() as i64);

    let kzg_params = kzg_da::KzgParams::setup();

    // P2P setup
    let p2p_stats = Arc::new(Mutex::new(P2pStats::default()));
    let p2p_enabled = args.p2p_port > 0;

    let node_name = if args.node_name.is_empty() {
        format!("node-{}", &hex::encode(rand::random::<[u8; 4]>()))
    } else {
        args.node_name.clone()
    };

    let mut p2p_cmd_tx = None;
    let mut p2p_evt_rx = None;
    let (sync_tx, sync_rx) = tokio::sync::mpsc::channel(256);
    let mut node_id = "local".to_string();

    if p2p_enabled {
        let bootstrap: Vec<String> = args
            .bootstrap_peers
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let keypair_path = format!("{}/node_key", args.data_path);

        let config = P2pConfig {
            listen_port: args.p2p_port,
            bootstrap_peers: bootstrap,
            node_name: node_name.clone(),
            keypair_path,
            max_connections: limits.p2p,
        };

        match p2p::spawn_p2p(config, p2p_stats.clone(), sync_tx.clone()).await {
            Ok((tx, rx, peer_id)) => {
                node_id = peer_id;
                p2p_cmd_tx = Some(tx);
                p2p_evt_rx = Some(rx);
                info!(node_id = %node_id, name = %node_name, "P2P gossip enabled");
            }
            Err(e) => {
                error!(error = %e, "Failed to start P2P — running in single-node mode");
            }
        }
    }

    // Recover remote chains from disk, re-verifying VDF continuity
    let local_iters = prover.iters;
    let mut settlement_engine = SettlementEngine::new(args.settlement_delay);
    for remote_node_id in data.list_remote_nodes() {
        if let Some((genesis, name, remote_iters)) = data.load_remote_chain_meta(&remote_node_id) {
            // Use the chain's own iters_per_step for verification, fall back to local
            let iters = remote_iters.unwrap_or(local_iters);
            let saved = data.load_remote_steps(&remote_node_id);
            let saved_count = saved.len();
            let (steps, failure) =
                sync::verify_steps(&remote_node_id, iters, ChainTip::genesis(), saved);
            if let Some(e) = failure {
                // The missing steps are fetched again from the peer
                warn!(
                    node = %remote_node_id,
                    kept = steps.len(),
                    saved = saved_count,
                    error = %e,
                    "Recovery: remote chain is only partly valid, truncating"
                );
            }
            if steps.is_empty() {
                continue;
            }
            info!(
                node = %remote_node_id,
                steps = steps.len(),
                iters,
                "Recovered and verified remote chain"
            );
            let mut chain = RemoteChain::new(remote_node_id.clone(), genesis, iters, name);
            chain.steps = steps;
            settlement_engine.remote_chains.insert(remote_node_id, chain);
        }
    }

    // Build committed blob hash index for O(1) dedup (bounded LRU)
    let mut committed_hashes = lru::LruCache::<String, ()>::new(
        NonZeroUsize::new(500_000).unwrap(),
    );
    for rec in &recovered_records {
        for b in &rec.blobs {
            committed_hashes.put(hex::encode(merkle::sha256(b.data.as_bytes())), ());
        }
    }

    let state = Arc::new(AppState {
        prover: Mutex::new(prover),
        blob_queue: Mutex::new(queued_blobs),
        step_records: Mutex::new(recovered_records),
        data: data.clone(),
        rate_limiter: rate_limit::RateLimiter::new(
            std::env::var("RATE_LIMIT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(100),
        ),
        kzg_params,
        node_id: node_id.clone(),
        node_name: node_name.clone(),
        p2p_cmd_tx: p2p_cmd_tx.clone(),
        settlement: Mutex::new(settlement_engine),
        p2p_stats: p2p_stats.clone(),
        committed_blob_hashes: Mutex::new(committed_hashes),
        settlement_cache: Mutex::new(None),
    });

    // Background step loop
    let s = state.clone();
    tokio::spawn(async move { step_loop(s).await });

    // Background tlock auto-decrypt loop
    let s = state.clone();
    tokio::spawn(async move { timelock::auto_decrypt_loop(s).await });

    // P2P event processing loop
    if let Some(evt_rx) = p2p_evt_rx {
        let (s, tx) = (state.clone(), sync_tx.clone());
        tokio::spawn(async move { p2p_event_loop(s, evt_rx, tx).await });
        if let Some(cmd_tx) = p2p_cmd_tx {
            tokio::spawn(sync::sync_loop(state.clone(), cmd_tx, sync_tx, sync_rx));
        }
    }

    let addr = format!("0.0.0.0:{}", args.http_port);
    info!(addr = %addr, node = %node_name, "Listening");
    info!("  POST /blob                - submit plaintext blob");
    info!("  POST /blob/encrypted      - submit encrypted blob (voluntary reveal)");
    info!("  POST /blob/timelock       - submit timelock-encrypted blob (auto-reveal)");
    info!("  POST /reveal              - reveal encryption key");
    info!("  GET  /status              - current state");
    info!("  GET  /step/{{n}}            - step details");
    info!("  GET  /verify              - verify proof chain");
    info!("  GET  /proof/export        - download compressed proof");
    info!("  GET  /step/{{n}}/chunk/{{i}} - DA chunk + merkle proof");
    info!("  GET  /metrics             - prometheus metrics");
    info!("  GET  /settlement/status   - multi-chain settlement view");
    info!("  GET  /p2p/status          - P2P network status");

    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            error!(addr = %addr, error = %e, "Failed to bind — is another instance running?");
            std::process::exit(1);
        }
    };
    // tap_io is a no-op that lets axum pass on the client address for our listener type
    let listener =
        LimitedListener::new(listener, limits.http, limits.http_per_ip, HTTP_IDLE_TIMEOUT)
            .tap_io(|_| {});
    if let Err(e) = axum::serve(
        listener,
        api::router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    {
        error!(error = %e, "Server error");
        std::process::exit(1);
    }
}

/// Per-peer step rate limiter with bounded memory (LRU eviction of stale peers).
struct PeerStepRateLimiter {
    /// peer_id -> list of step reception timestamps (kept for last 60s)
    windows: lru::LruCache<String, Vec<Instant>>,
}

impl PeerStepRateLimiter {
    fn new() -> Self {
        Self {
            windows: lru::LruCache::new(NonZeroUsize::new(10_000).unwrap()),
        }
    }

    /// Returns true if the peer is within rate limit, false if throttled.
    fn check(&mut self, peer_id: &str) -> bool {
        let now = Instant::now();
        let cutoff = now - Duration::from_secs(60);

        if let Some(timestamps) = self.windows.get_mut(peer_id) {
            timestamps.retain(|t| *t > cutoff);
            if timestamps.len() >= PEER_STEPS_PER_MINUTE {
                return false;
            }
            timestamps.push(now);
            true
        } else {
            self.windows.put(peer_id.to_string(), vec![now]);
            true
        }
    }
}

/// Process incoming P2P events: gossiped blobs and steps from peers.
async fn p2p_event_loop(
    state: Arc<AppState>,
    mut evt_rx: tokio::sync::mpsc::Receiver<P2pEvent>,
    sync_tx: tokio::sync::mpsc::Sender<SyncEvent>,
) {
    let mut peer_rate = PeerStepRateLimiter::new();

    while let Some(event) = evt_rx.recv().await {
        match event {
            P2pEvent::ReceivedBlob(gossip_blob, source_peer) => {
                // Verify origin_node matches authenticated gossipsub source
                if gossip_blob.origin_node != source_peer {
                    warn!(
                        claimed = %gossip_blob.origin_node,
                        actual = %source_peer,
                        "Blob origin_node mismatch — rejecting"
                    );
                    continue;
                }

                // Verify blob_hash matches actual blob data
                let computed_hash =
                    hex::encode(merkle::sha256(gossip_blob.blob.data.as_bytes()));
                if computed_hash != gossip_blob.blob_hash {
                    warn!(
                        claimed = %gossip_blob.blob_hash,
                        computed = %computed_hash,
                        "Blob hash mismatch — rejecting"
                    );
                    continue;
                }

                // Validate blob payload size (same limit as HTTP API)
                if gossip_blob.blob.data.len() > api::MAX_BLOB_BYTES {
                    warn!(
                        size = gossip_blob.blob.data.len(),
                        max = api::MAX_BLOB_BYTES,
                        "Gossiped blob exceeds max size — rejecting"
                    );
                    continue;
                }

                // Validate sequencer_id is present
                if gossip_blob.blob.sequencer_id.is_empty() {
                    warn!("Gossiped blob has empty sequencer_id — rejecting");
                    continue;
                }

                // O(1) dedup against committed blobs
                let hash = gossip_blob.blob_hash.clone();
                {
                    let committed = state.committed_blob_hashes.lock().await;
                    if committed.peek(&hash).is_some() {
                        continue;
                    }
                }

                // O(queue_len) dedup against pending queue
                let already_queued = {
                    let q = state.blob_queue.lock().await;
                    q.iter().any(|b| {
                        hex::encode(merkle::sha256(b.blob.data.as_bytes())) == hash
                    })
                };
                if already_queued {
                    continue;
                }

                info!(
                    hash = %hash,
                    from = %source_peer,
                    "Received gossiped blob"
                );
                if let Err(e) = state.enqueue(gossip_blob.blob).await {
                    error!(error = %e, hash = %hash, "Failed to save gossiped blob, dropping");
                }
            }
            P2pEvent::ReceivedStep(gossip_step, source_peer) => {
                let GossipStep {
                    step,
                    chain_genesis,
                    iters_per_step,
                    ..
                } = gossip_step;
                let node_id = source_peer.to_base58();
                let step_num = step.step_number;

                // Don't process our own steps
                if node_id == state.node_id {
                    continue;
                }

                // Per-peer rate limiting
                if !peer_rate.check(&node_id) {
                    warn!(
                        from_node = %node_id,
                        step = step_num,
                        "Peer step rate limit exceeded — dropping"
                    );
                    continue;
                }

                let (known, tip) = {
                    let settlement = state.settlement.lock().await;
                    (
                        settlement.check_chain(&node_id, chain_genesis, iters_per_step),
                        settlement.tip(&node_id),
                    )
                };
                if let Err(e) = known {
                    warn!(from_node = %node_id, step = step_num, error = %e, "Rejected gossiped step");
                    continue;
                }
                if step_num < tip.height {
                    continue; // already have it
                }
                if step_num > tip.height {
                    info!(
                        from_node = %node_id,
                        step = step_num,
                        have = tip.height,
                        "Missing earlier steps from peer, catching up"
                    );
                    // If the channel is full, the periodic catch-up covers it
                    let _ = sync_tx.try_send(SyncEvent::Behind(source_peer));
                    continue;
                }

                // Verification re-runs the VDF, so keep it off the async runtime
                let id = node_id.clone();
                let verified = tokio::task::spawn_blocking(move || {
                    sync::verify_step(&id, iters_per_step, &tip, &step).map(|()| step)
                })
                .await
                .unwrap_or_else(|e| Err(format!("verification crashed: {e}")));
                let step = match verified {
                    Ok(step) => step,
                    Err(e) => {
                        warn!(from_node = %node_id, step = step_num, error = %e, "Rejected gossiped step");
                        continue;
                    }
                };

                {
                    let mut settlement = state.settlement.lock().await;
                    if let Err(e) = settlement.append_step(
                        &node_id,
                        chain_genesis,
                        iters_per_step,
                        step.clone(),
                    ) {
                        // Catch-up can add the same step while we verify it
                        info!(from_node = %node_id, step = step_num, reason = %e, "Gossiped step not added");
                        continue;
                    }
                    metrics::REMOTE_CHAINS_KNOWN.set(settlement.remote_chains.len() as i64);
                }
                info!(
                    from_node = %node_id,
                    step = step_num,
                    iters = iters_per_step,
                    "Received and verified gossiped step"
                );
                if let Err(e) =
                    state
                        .data
                        .save_remote_steps(&node_id, chain_genesis, iters_per_step, &[step])
                {
                    error!(error = %e, "Failed to save remote step");
                }
            }
        }
    }
}

async fn step_loop(state: Arc<AppState>) {
    let interval = Duration::from_secs(
        std::env::var("STEP_INTERVAL")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(10),
    );
    let mut more_queued = false;
    loop {
        // Work through a backlog without waiting
        if !more_queued {
            tokio::time::sleep(interval).await;
        }

        let queued: Vec<QueuedBlob> = {
            let mut q = state.blob_queue.lock().await;
            more_queued = false;
            if q.is_empty() {
                continue;
            }
            let batch = persist::take_batch(&mut q, MAX_STEP_BYTES);
            more_queued = !q.is_empty();
            metrics::BLOB_QUEUE_LENGTH.set(q.len() as i64);
            batch
        };

        // A step is seconds of CPU and disk work. On a runtime thread it can stall all
        // network I/O, so it runs on a blocking thread.
        let s = state.clone();
        match tokio::task::spawn_blocking(move || process_step(&s, queued)).await {
            Ok(Ok(gossip)) => {
                if let (Some(tx), Some(gossip)) = (&state.p2p_cmd_tx, gossip) {
                    let _ = tx.send(P2pCommand::GossipStep(gossip)).await;
                }
            }
            Ok(Err(StepFailed)) => more_queued = false, // wait before retrying
            Err(e) => {
                // Without this the server would keep accepting blobs but never commit them.
                error!(
                    error = %e,
                    "Step processing crashed, stopping. Uncommitted blobs are still queued on disk."
                );
                std::process::exit(1);
            }
        }
    }
}

/// Proving a step failed; its blobs are back in the queue.
struct StepFailed;

/// Commit one batch of blobs as a new step. Blocking: call it off the async runtime.
///
/// Returns the step to gossip if P2P is enabled. If proving fails, the blobs go back to
/// the front of the queue.
fn process_step(
    state: &AppState,
    queued: Vec<QueuedBlob>,
) -> Result<Option<GossipStep>, StepFailed> {
    let queue_ids: Vec<u64> = queued.iter().map(|q| q.id).collect();
    let blobs: Vec<Blob> = queued.iter().map(|q| q.blob.clone()).collect();
    info!(count = blobs.len(), "Processing blobs");

    let mut leaf_hashes: Vec<[u8; 32]> = blobs
        .iter()
        .map(|b| merkle::sha256(b.data.as_bytes()))
        .collect();
    let root = merkle::merkle_root(&mut leaf_hashes);

    // Encoding is the slow part, so do it before taking the prover lock, which /status and
    // other endpoints need. Only this loop adds steps, so the step number can't change.
    let step_num = state.prover.blocking_lock().step_count;
    let da = encode_and_save_chunks(state, step_num, &blobs);

    let mut prover = state.prover.blocking_lock();

    // Capture prev VDF state for gossip
    let prev_vdf_x = prover::field_to_hex(&prover.vdf_x);
    let prev_vdf_y = prover::field_to_hex(&prover.vdf_y);

    let step_start = Instant::now();
    if let Err(e) = prover.prove_step(&root) {
        error!(error = %e, "Step failed");
        metrics::PROOF_VERIFY_FAILURES.inc();
        let mut q = state.blob_queue.blocking_lock();
        let mut returned = queued;
        returned.append(&mut *q);
        *q = returned;
        metrics::BLOB_QUEUE_LENGTH.set(q.len() as i64);
        return Err(StepFailed);
    }
    metrics::VDF_STEP_DURATION.observe(step_start.elapsed().as_secs_f64());
    metrics::STEPS_TOTAL.inc();
    metrics::BLOBS_COMMITTED.inc_by(blobs.len() as u64);
    metrics::DA_CHUNKS_ENCODED.inc_by(da.total_chunks as u64);

    // Update committed blob hash index for O(1) dedup
    {
        let mut committed = state.committed_blob_hashes.blocking_lock();
        for b in &blobs {
            committed.put(hex::encode(merkle::sha256(b.data.as_bytes())), ());
        }
    }

    let blob_count = blobs.len();
    let record = StepRecord {
        step_number: step_num,
        vdf_x: prover::field_to_hex(&prover.vdf_x),
        vdf_y: prover::field_to_hex(&prover.vdf_y),
        merkle_root: hex::encode(root),
        blobs,
        created_at: now(),
        da_chunk_root: Some(hex::encode(da.chunk_root)),
        da_total_chunks: Some(da.total_chunks),
        da_data_chunks: Some(da.data_chunks),
        da_original_len: Some(da.original_len),
        kzg_commitment_hex: da.kzg_commitment_hex,
        kzg_vk_hex: da.kzg_vk_hex,
        node_id: Some(state.node_id.clone()),
    };
    save_step_or_exit(state, &prover, &record, &queue_ids);

    let gossip = state.p2p_cmd_tx.is_some().then(|| GossipStep {
        step: record.clone(),
        chain_genesis: prover.genesis_timestamp,
        prev_vdf_x,
        prev_vdf_y,
        iters_per_step: prover.iters,
    });
    state.step_records.blocking_lock().push(record);
    info!(
        step = prover.step_count,
        blobs = blob_count,
        da_chunks = da.total_chunks,
        "Step complete"
    );
    Ok(gossip)
}

/// Data-availability details of an encoded blob batch.
struct DaInfo {
    chunk_root: [u8; 32],
    total_chunks: usize,
    data_chunks: usize,
    original_len: usize,
    kzg_commitment_hex: Option<String>,
    kzg_vk_hex: Option<String>,
}

/// Erasure-code a blob batch and save its chunks. Uses KZG, or plain Reed-Solomon if the
/// batch is too large for the KZG parameters.
fn encode_and_save_chunks(state: &AppState, step_num: usize, blobs: &[Blob]) -> DaInfo {
    let blob_bytes = serde_json::to_vec(blobs).expect("serialize blobs");
    let save_chunks = |chunks: &[Vec<u8>]| {
        if let Err(e) = state.data.save_chunks(step_num, chunks) {
            error!(error = %e, "Failed to save chunks");
        }
        let hashes: Vec<[u8; 32]> = chunks.iter().map(|c| merkle::sha256(c)).collect();
        merkle::MerkleTree::build(&hashes).root()
    };

    let encoded = match state.kzg_params.encode(&blob_bytes) {
        Ok(e) => e,
        Err(e) => {
            error!(error = %e, "KZG encode failed, falling back to RS");
            let chunks = erasure::encode(&blob_bytes);
            return DaInfo {
                chunk_root: save_chunks(&chunks),
                total_chunks: chunks.len(),
                data_chunks: erasure::DATA_SHARDS,
                original_len: blob_bytes.len(),
                kzg_commitment_hex: None,
                kzg_vk_hex: None,
            };
        }
    };

    let chunk_root = save_chunks(&encoded.chunks);
    for (i, (proof, eval_pt)) in encoded
        .kzg_proofs
        .iter()
        .zip(encoded.eval_points.iter())
        .enumerate()
    {
        if let Err(e) = state.data.save_kzg_proof(step_num, i, proof) {
            error!(error = %e, chunk = i, "Failed to save KZG proof");
        }
        if let Err(e) = state.data.save_kzg_eval_point(step_num, i, eval_pt) {
            error!(error = %e, chunk = i, "Failed to save eval point");
        }
    }
    DaInfo {
        chunk_root,
        total_chunks: encoded.n_total,
        data_chunks: encoded.n_data,
        original_len: blob_bytes.len(),
        kzg_commitment_hex: Some(hex::encode(&encoded.commitment)),
        kzg_vk_hex: Some(hex::encode(&encoded.vk)),
    }
}

/// Persist a completed step, or stop the server if that fails.
///
/// Carrying on would extend the in-memory chain past what is on disk, leaving a gap that
/// makes the saved chain unrecoverable. Stopping is safe: the step's blobs are still in
/// the on-disk queue and are committed after a restart.
fn save_step_or_exit(
    state: &AppState,
    prover: &ProverState,
    record: &StepRecord,
    queue_ids: &[u64],
) {
    if let Err(e) = state
        .data
        .save_step_atomic(&prover.chain_state(), record, queue_ids)
    {
        error!(
            error = %e,
            step = record.step_number,
            "Failed to save step, stopping. Its blobs are still queued on disk and will be \
             committed after a restart."
        );
        std::process::exit(1);
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
