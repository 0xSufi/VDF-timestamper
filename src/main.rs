mod api;
mod circuit;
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
mod timelock;
mod types;

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tracing::{error, info, warn};

use api::AppState;
use p2p::{P2pCommand, P2pConfig, P2pEvent, P2pStats};
use persist::{DataDir, QueuedBlob};
use prover::ProverState;
use settlement::SettlementEngine;
use types::{Blob, GossipBlob, GossipStep, StepRecord};

use clap::Parser;

/// Acceptable iters_per_step range for remote steps.
/// Peers outside this range are rejected to prevent:
///   - Fast-forward attacks (iters too low → trivial delay)
///   - CPU DoS (iters too high → verification takes too long)
const MIN_ITERS_PER_STEP: usize = 512;
const MAX_ITERS_PER_STEP: usize = 8192;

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

    let data = DataDir::open(&args.data_path);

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
        };

        match p2p::spawn_p2p(config, p2p_stats.clone()).await {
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
            let verify_iters = remote_iters.unwrap_or(local_iters);
            if verify_iters < MIN_ITERS_PER_STEP || verify_iters > MAX_ITERS_PER_STEP {
                warn!(
                    node = %remote_node_id,
                    iters = verify_iters,
                    "Recovery: remote chain iters out of range — skipping"
                );
                continue;
            }
            let chain = settlement_engine.get_or_create_chain(&remote_node_id, genesis, name);
            let steps = data.load_remote_steps(&remote_node_id);
            let mut prev_x = String::new();
            let mut prev_y = String::new();
            let mut accepted = 0usize;
            for (i, step) in steps.into_iter().enumerate() {
                // Re-verify merkle root
                let mut leaf_hashes: Vec<[u8; 32]> = step
                    .blobs
                    .iter()
                    .map(|b| merkle::sha256(b.data.as_bytes()))
                    .collect();
                let recomputed_root = hex::encode(merkle::merkle_root(&mut leaf_hashes));
                if recomputed_root != step.merkle_root {
                    warn!(
                        node = %remote_node_id,
                        step = i,
                        "Recovery: merkle root mismatch — truncating chain"
                    );
                    break;
                }
                // Re-verify VDF if we have prev state
                if i > 0 {
                    if let Err(e) = prover::verify_vdf_step(
                        &prev_x,
                        &prev_y,
                        &step.merkle_root,
                        verify_iters,
                        &step.vdf_x,
                        &step.vdf_y,
                    ) {
                        warn!(
                            node = %remote_node_id,
                            step = i,
                            error = %e,
                            "Recovery: VDF verification failed — truncating chain"
                        );
                        break;
                    }
                }
                prev_x = step.vdf_x.clone();
                prev_y = step.vdf_y.clone();
                chain.steps.push(step);
                accepted += 1;
            }
            info!(
                node = %remote_node_id,
                steps = accepted,
                iters = verify_iters,
                "Recovered and verified remote chain"
            );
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
        let s = state.clone();
        tokio::spawn(async move { p2p_event_loop(s, evt_rx).await });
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
async fn p2p_event_loop(state: Arc<AppState>, mut evt_rx: tokio::sync::mpsc::Receiver<P2pEvent>) {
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
                let step_node = gossip_step
                    .step
                    .node_id
                    .as_deref()
                    .unwrap_or("unknown");
                let step_num = gossip_step.step.step_number;

                // Don't process our own steps
                if step_node == state.node_id {
                    continue;
                }

                // Per-peer rate limiting
                if !peer_rate.check(&source_peer) {
                    warn!(
                        from_node = %step_node,
                        step = step_num,
                        "Peer step rate limit exceeded — dropping"
                    );
                    continue;
                }

                // Verify node_id matches authenticated gossipsub source
                if step_node != source_peer {
                    warn!(
                        claimed = %step_node,
                        actual = %source_peer,
                        step = step_num,
                        "Step node_id mismatch — rejecting"
                    );
                    continue;
                }

                // Verify merkle root matches claimed blobs
                {
                    let mut leaf_hashes: Vec<[u8; 32]> = gossip_step
                        .step
                        .blobs
                        .iter()
                        .map(|b| merkle::sha256(b.data.as_bytes()))
                        .collect();
                    let recomputed_root = hex::encode(merkle::merkle_root(&mut leaf_hashes));
                    if recomputed_root != gossip_step.step.merkle_root {
                        warn!(
                            from_node = %step_node,
                            step = step_num,
                            claimed_root = %gossip_step.step.merkle_root,
                            computed_root = %recomputed_root,
                            "Merkle root mismatch — rejecting"
                        );
                        continue;
                    }
                }

                // Enforce iters_per_step bounds to prevent:
                //   - Fast-forward attacks (too low → trivial VDF delay)
                //   - CPU DoS (too high → verification burns CPU for minutes)
                let iters = gossip_step.iters_per_step;
                if iters < MIN_ITERS_PER_STEP || iters > MAX_ITERS_PER_STEP {
                    warn!(
                        from_node = %step_node,
                        step = step_num,
                        iters = iters,
                        min = MIN_ITERS_PER_STEP,
                        max = MAX_ITERS_PER_STEP,
                        "iters_per_step out of acceptable range — rejecting"
                    );
                    continue;
                }

                // Verify VDF computation by re-execution on a blocking thread
                // to avoid starving the async runtime
                let prev_x = gossip_step.prev_vdf_x.clone();
                let prev_y = gossip_step.prev_vdf_y.clone();
                let merkle_root = gossip_step.step.merkle_root.clone();
                let claimed_x = gossip_step.step.vdf_x.clone();
                let claimed_y = gossip_step.step.vdf_y.clone();
                let vdf_result = tokio::task::spawn_blocking(move || {
                    prover::verify_vdf_step(
                        &prev_x,
                        &prev_y,
                        &merkle_root,
                        iters,
                        &claimed_x,
                        &claimed_y,
                    )
                })
                .await;

                match vdf_result {
                    Ok(Ok(())) => {} // VDF verified
                    Ok(Err(e)) => {
                        warn!(
                            from_node = %step_node,
                            step = step_num,
                            error = %e,
                            "VDF verification failed — rejecting"
                        );
                        continue;
                    }
                    Err(e) => {
                        error!(
                            from_node = %step_node,
                            step = step_num,
                            error = %e,
                            "VDF verification task panicked"
                        );
                        continue;
                    }
                }

                info!(
                    from_node = %step_node,
                    step = step_num,
                    iters = iters,
                    "Received and verified gossiped step"
                );

                let mut settlement = state.settlement.lock().await;
                let chain = settlement.get_or_create_chain(
                    step_node,
                    gossip_step.chain_genesis,
                    None,
                );

                match chain.try_append_step(
                    gossip_step.step.clone(),
                    &gossip_step.prev_vdf_x,
                    &gossip_step.prev_vdf_y,
                ) {
                    Ok(()) => {
                        // Persist to disk
                        if let Err(e) = state.data.save_remote_step(step_node, &gossip_step.step) {
                            error!(error = %e, "Failed to save remote step");
                        }
                        if let Err(e) = state.data.save_remote_chain_meta(
                            step_node,
                            gossip_step.chain_genesis,
                            None,
                            Some(gossip_step.iters_per_step),
                        ) {
                            error!(error = %e, "Failed to save remote chain meta");
                        }
                        metrics::REMOTE_CHAINS_KNOWN
                            .set(settlement.remote_chains.len() as i64);
                    }
                    Err(e) => {
                        warn!(
                            from_node = %step_node,
                            step = step_num,
                            error = %e,
                            "Rejected gossiped step (chain continuity)"
                        );
                    }
                }
            }
            P2pEvent::PeerConnected(peer_id) => {
                info!(peer = %peer_id, "Peer connected");
            }
            P2pEvent::PeerDisconnected(peer_id) => {
                info!(peer = %peer_id, "Peer disconnected");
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
    loop {
        tokio::time::sleep(interval).await;

        let queued: Vec<QueuedBlob> = {
            let mut q = state.blob_queue.lock().await;
            if q.is_empty() {
                continue;
            }
            std::mem::take(&mut *q)
        };

        let (queue_ids, blobs): (Vec<u64>, Vec<Blob>) =
            queued.into_iter().map(|q| (q.id, q.blob)).unzip();

        info!(count = blobs.len(), "Processing blobs");
        metrics::BLOB_QUEUE_LENGTH.set(0);

        let mut leaf_hashes: Vec<[u8; 32]> = blobs
            .iter()
            .map(|b| merkle::sha256(b.data.as_bytes()))
            .collect();
        let root = merkle::merkle_root(&mut leaf_hashes);

        let mut prover = state.prover.lock().await;

        // Capture prev VDF state for gossip
        let prev_vdf_x = prover::field_to_hex(&prover.vdf_x);
        let prev_vdf_y = prover::field_to_hex(&prover.vdf_y);

        let step_start = std::time::Instant::now();
        match prover.prove_step(&root) {
            Ok(()) => {
                metrics::VDF_STEP_DURATION.observe(step_start.elapsed().as_secs_f64());
                metrics::STEPS_TOTAL.inc();
                metrics::BLOBS_COMMITTED.inc_by(blobs.len() as u64);

                let step_num = prover.step_count - 1;

                // Update committed blob hash index for O(1) dedup
                {
                    let blob_hashes: Vec<String> = blobs
                        .iter()
                        .map(|b| hex::encode(merkle::sha256(b.data.as_bytes())))
                        .collect();
                    let mut committed = state.committed_blob_hashes.lock().await;
                    for h in blob_hashes {
                        committed.put(h, ());
                    }
                }

                // KZG erasure-encode the blob batch for data availability
                let blob_bytes = serde_json::to_vec(&blobs).expect("serialize blobs");
                let original_len = blob_bytes.len();
                let encoded = match state.kzg_params.encode(&blob_bytes) {
                    Ok(e) => e,
                    Err(e) => {
                        error!(error = %e, "KZG encode failed, falling back to RS");
                        let chunks = erasure::encode(&blob_bytes);
                        let chunk_hashes: Vec<[u8; 32]> =
                            chunks.iter().map(|c| merkle::sha256(c)).collect();
                        let chunk_tree = merkle::MerkleTree::build(&chunk_hashes);
                        let chunk_root = chunk_tree.root();
                        if let Err(e) = state.data.save_chunks(step_num, &chunks) {
                            error!(error = %e, "Failed to save chunks");
                        }
                        metrics::DA_CHUNKS_ENCODED.inc_by(chunks.len() as u64);
                        let record = StepRecord {
                            step_number: step_num,
                            vdf_x: prover::field_to_hex(&prover.vdf_x),
                            vdf_y: prover::field_to_hex(&prover.vdf_y),
                            merkle_root: hex::encode(root),
                            blobs: blobs.clone(),
                            created_at: now(),
                            da_chunk_root: Some(hex::encode(chunk_root)),
                            da_total_chunks: Some(chunks.len()),
                            da_data_chunks: Some(erasure::DATA_SHARDS),
                            da_original_len: Some(original_len),
                            kzg_commitment_hex: None,
                            kzg_vk_hex: None,
                            node_id: Some(state.node_id.clone()),
                        };
                        save_step_or_exit(&state, &prover, &record, &queue_ids);
                        gossip_step(&state, &record, &prev_vdf_x, &prev_vdf_y, &prover).await;
                        state.step_records.lock().await.push(record);
                        info!(step = prover.step_count, blobs = blobs.len(), "Step complete (RS fallback)");
                        continue;
                    }
                };

                metrics::DA_CHUNKS_ENCODED.inc_by(encoded.n_total as u64);

                // Merkle tree over KZG chunks
                let chunk_hashes: Vec<[u8; 32]> =
                    encoded.chunks.iter().map(|c| merkle::sha256(c)).collect();
                let chunk_tree = merkle::MerkleTree::build(&chunk_hashes);
                let chunk_root = chunk_tree.root();

                // Save chunks + KZG proofs + eval points to disk
                if let Err(e) = state.data.save_chunks(step_num, &encoded.chunks) {
                    error!(error = %e, "Failed to save chunks");
                }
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

                let record = StepRecord {
                    step_number: step_num,
                    vdf_x: prover::field_to_hex(&prover.vdf_x),
                    vdf_y: prover::field_to_hex(&prover.vdf_y),
                    merkle_root: hex::encode(root),
                    blobs: blobs.clone(),
                    created_at: now(),
                    da_chunk_root: Some(hex::encode(chunk_root)),
                    da_total_chunks: Some(encoded.n_total),
                    da_data_chunks: Some(encoded.n_data),
                    da_original_len: Some(original_len),
                    kzg_commitment_hex: Some(hex::encode(&encoded.commitment)),
                    kzg_vk_hex: Some(hex::encode(&encoded.vk)),
                    node_id: Some(state.node_id.clone()),
                };

                save_step_or_exit(&state, &prover, &record, &queue_ids);

                // Gossip step to peers
                gossip_step(&state, &record, &prev_vdf_x, &prev_vdf_y, &prover).await;

                state.step_records.lock().await.push(record);
                info!(
                    step = prover.step_count,
                    blobs = blobs.len(),
                    da_chunks = encoded.n_total,
                    "Step complete"
                );
            }
            Err(e) => {
                error!(error = %e, "Step failed");
                metrics::PROOF_VERIFY_FAILURES.inc();
                let mut q = state.blob_queue.lock().await;
                let mut returned: Vec<QueuedBlob> = queue_ids
                    .into_iter()
                    .zip(blobs)
                    .map(|(id, blob)| QueuedBlob { id, blob })
                    .collect();
                returned.append(&mut *q);
                *q = returned;
            }
        }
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

async fn gossip_step(
    state: &Arc<AppState>,
    record: &StepRecord,
    prev_vdf_x: &str,
    prev_vdf_y: &str,
    prover: &ProverState,
) {
    if let Some(tx) = &state.p2p_cmd_tx {
        let gossip = GossipStep {
            step: record.clone(),
            chain_genesis: prover.genesis_timestamp,
            prev_vdf_x: prev_vdf_x.to_string(),
            prev_vdf_y: prev_vdf_y.to_string(),
            iters_per_step: prover.iters,
        };
        let _ = tx.send(P2pCommand::GossipStep(gossip)).await;
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
