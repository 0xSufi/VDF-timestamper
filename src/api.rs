use axum::{
    extract::{ConnectInfo, Path, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::merkle;
use crate::p2p::{P2pCommand, P2pStats};
use crate::persist::{DataDir, QueuedBlob};
use crate::prover::ProverState;
use crate::rate_limit::RateLimiter;
use crate::settlement::SettlementEngine;
use crate::types::*;

/// Maximum blob payload size in bytes (64 KB).
/// Larger blobs exceed KZG MAX_DEGREE and risk OOM in erasure encoding.
pub const MAX_BLOB_BYTES: usize = 64 * 1024;

/// Settlement cache TTL in seconds. Prevents O(all_blobs) recomputation on every request.
const SETTLEMENT_CACHE_TTL_SECS: u64 = 5;

pub struct AppState {
    pub prover: Mutex<ProverState>,
    /// Blobs waiting for the next step. Every entry is also in the on-disk queue;
    /// add blobs through `enqueue`, not directly.
    pub blob_queue: Mutex<Vec<QueuedBlob>>,
    pub step_records: Mutex<Vec<StepRecord>>,
    pub data: DataDir,
    pub rate_limiter: RateLimiter,
    pub kzg_params: crate::kzg_da::KzgParams,
    // P2P fields (None when running in single-node mode)
    pub node_id: String,
    pub node_name: String,
    pub p2p_cmd_tx: Option<tokio::sync::mpsc::Sender<P2pCommand>>,
    pub settlement: Mutex<SettlementEngine>,
    pub p2p_stats: Arc<Mutex<P2pStats>>,
    /// O(1) lookup for committed blob hashes with bounded memory (LRU eviction).
    pub committed_blob_hashes: Mutex<lru::LruCache<String, ()>>,
    /// TTL cache for settlement computation (avoids O(all_blobs) recomputation per request).
    pub settlement_cache: Mutex<Option<(std::time::Instant, SettlementStatusResponse)>>,
}

impl AppState {
    /// Save a blob to disk, then queue it for the next step. Returns its queue position.
    ///
    /// Runs on a blocking thread, which also means it finishes even if the caller is
    /// cancelled: a blob never ends up on disk but missing from the in-memory queue.
    pub async fn enqueue(self: &Arc<Self>, blob: Blob) -> Result<usize, String> {
        let state = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let queued = state.data.enqueue_blob(blob)?;
            let mut q = state.blob_queue.blocking_lock();
            let pos = q.len();
            q.push(queued);
            crate::metrics::BLOB_QUEUE_LENGTH.set(q.len() as i64);
            Ok(pos)
        })
        .await
        .map_err(|e| format!("enqueue task: {e}"))?
    }
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/blob", post(submit_blob))
        .route("/blob/encrypted", post(submit_encrypted_blob))
        .route("/blob/timelock", post(submit_timelock_blob))
        .route("/reveal", post(reveal_blob))
        .route("/status", get(get_status))
        .route("/step/{n}", get(get_step))
        .route("/verify", get(verify))
        .route("/proof/export", get(export_proof))
        .route("/step/{n}/chunk/{index}", get(get_chunk))
        .route("/metrics", get(metrics_endpoint))
        .route("/settlement/status", get(settlement_status))
        .route("/p2p/status", get(p2p_status))
        .with_state(state)
}

async fn submit_blob(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(sub): Json<BlobSubmission>,
) -> Result<Json<BlobResponse>, StatusCode> {
    if !state.rate_limiter.check(addr.ip()).await {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    if sub.sequencer_id.is_empty() || sub.data.is_empty() {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    if sub.data.len() > MAX_BLOB_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let hash = hex::encode(merkle::sha256(sub.data.as_bytes()));
    let blob = Blob {
        sequencer_id: sub.sequencer_id,
        data: sub.data,
        received_at: now(),
        encrypted: false,
        nonce_hex: None,
        commitment_hex: None,
        tlock_ciphertext_hex: None,
        tlock_round: None,
        tlock_decrypted: None,
    };
    let pos = state.enqueue(blob.clone()).await.map_err(|e| {
        tracing::error!(error = %e, "Failed to save blob, rejecting submission");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    // Gossip to peers
    if let Some(tx) = &state.p2p_cmd_tx {
        let gossip = GossipBlob {
            blob_hash: hash.clone(),
            blob,
            origin_node: state.node_id.clone(),
        };
        let _ = tx.send(P2pCommand::GossipBlob(gossip)).await;
    }

    Ok(Json(BlobResponse {
        blob_hash: hash,
        queue_position: pos,
    }))
}

async fn submit_encrypted_blob(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(sub): Json<EncryptedBlobSubmission>,
) -> Result<Json<BlobResponse>, StatusCode> {
    if !state.rate_limiter.check(addr.ip()).await {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    if sub.sequencer_id.is_empty() || sub.ciphertext_hex.is_empty() {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    if sub.ciphertext_hex.len() > MAX_BLOB_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    // Server sees only opaque ciphertext — can't discriminate on content
    let hash = hex::encode(merkle::sha256(sub.ciphertext_hex.as_bytes()));
    let blob = Blob {
        sequencer_id: sub.sequencer_id,
        data: sub.ciphertext_hex,
        received_at: now(),
        encrypted: true,
        nonce_hex: Some(sub.nonce_hex),
        commitment_hex: Some(sub.commitment_hex),
        tlock_ciphertext_hex: None,
        tlock_round: None,
        tlock_decrypted: None,
    };
    let pos = state.enqueue(blob.clone()).await.map_err(|e| {
        tracing::error!(error = %e, "Failed to save blob, rejecting submission");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    if let Some(tx) = &state.p2p_cmd_tx {
        let gossip = GossipBlob {
            blob_hash: hash.clone(),
            blob,
            origin_node: state.node_id.clone(),
        };
        let _ = tx.send(P2pCommand::GossipBlob(gossip)).await;
    }

    Ok(Json(BlobResponse {
        blob_hash: hash,
        queue_position: pos,
    }))
}

async fn submit_timelock_blob(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(sub): Json<TimelockBlobSubmission>,
) -> Result<Json<BlobResponse>, StatusCode> {
    if !state.rate_limiter.check(addr.ip()).await {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    if sub.sequencer_id.is_empty() || sub.ciphertext_hex.is_empty() {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    if sub.ciphertext_hex.len() > MAX_BLOB_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    // Hash the AES ciphertext for identification
    let hash = hex::encode(merkle::sha256(sub.ciphertext_hex.as_bytes()));
    let blob = Blob {
        sequencer_id: sub.sequencer_id,
        data: sub.ciphertext_hex,
        received_at: now(),
        encrypted: true,
        nonce_hex: Some(sub.nonce_hex),
        commitment_hex: Some(sub.commitment_hex),
        tlock_ciphertext_hex: Some(sub.tlock_ciphertext_hex),
        tlock_round: Some(sub.tlock_round),
        tlock_decrypted: Some(false),
    };
    let pos = state.enqueue(blob.clone()).await.map_err(|e| {
        tracing::error!(error = %e, "Failed to save blob, rejecting submission");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    if let Some(tx) = &state.p2p_cmd_tx {
        let gossip = GossipBlob {
            blob_hash: hash.clone(),
            blob,
            origin_node: state.node_id.clone(),
        };
        let _ = tx.send(P2pCommand::GossipBlob(gossip)).await;
    }

    Ok(Json(BlobResponse {
        blob_hash: hash,
        queue_position: pos,
    }))
}

async fn reveal_blob(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RevealRequest>,
) -> Json<RevealResponse> {
    let recs = state.step_records.lock().await;
    let Some(rec) = recs.get(req.step_number) else {
        return Json(RevealResponse {
            valid: false,
            plaintext: None,
            message: format!("step {} not found", req.step_number),
        });
    };
    let Some(blob) = rec.blobs.get(req.blob_index) else {
        return Json(RevealResponse {
            valid: false,
            plaintext: None,
            message: format!(
                "blob index {} not found in step {}",
                req.blob_index, req.step_number
            ),
        });
    };
    if !blob.encrypted {
        return Json(RevealResponse {
            valid: false,
            plaintext: Some(blob.data.clone()),
            message: "blob is not encrypted".into(),
        });
    }

    // Decode key, nonce, ciphertext
    let key: [u8; 32] = match hex::decode(&req.key_hex) {
        Ok(k) if k.len() == 32 => k.try_into().unwrap(),
        _ => {
            return Json(RevealResponse {
                valid: false,
                plaintext: None,
                message: "invalid key (expected 32 bytes hex)".into(),
            })
        }
    };
    let nonce: [u8; 12] = match blob.nonce_hex.as_deref().and_then(|n| hex::decode(n).ok()) {
        Some(n) if n.len() == 12 => n.try_into().unwrap(),
        _ => {
            return Json(RevealResponse {
                valid: false,
                plaintext: None,
                message: "missing or invalid nonce".into(),
            })
        }
    };
    let ciphertext = match hex::decode(&blob.data) {
        Ok(ct) => ct,
        Err(_) => {
            return Json(RevealResponse {
                valid: false,
                plaintext: None,
                message: "failed to decode ciphertext".into(),
            })
        }
    };

    // Decrypt
    let plaintext_bytes = match crate::crypto::decrypt(&key, &nonce, &ciphertext) {
        Ok(pt) => pt,
        Err(e) => {
            return Json(RevealResponse {
                valid: false,
                plaintext: None,
                message: e,
            })
        }
    };
    let plaintext = String::from_utf8_lossy(&plaintext_bytes).to_string();

    // Verify commitment: SHA256(plaintext) must match
    let computed_commitment = hex::encode(merkle::sha256(&plaintext_bytes));
    let commitment_matches = blob
        .commitment_hex
        .as_deref()
        .map(|c| c == computed_commitment)
        .unwrap_or(false);

    if !commitment_matches {
        return Json(RevealResponse {
            valid: false,
            plaintext: Some(plaintext),
            message: "commitment mismatch - decrypted plaintext doesn't match submitted commitment"
                .into(),
        });
    }

    // Persist the reveal
    if let Err(e) =
        state
            .data
            .save_reveal(req.step_number, req.blob_index, &req.key_hex, &plaintext)
    {
        tracing::error!(error = %e, "Failed to save reveal");
    }

    Json(RevealResponse {
        valid: true,
        plaintext: Some(plaintext),
        message: "reveal verified - plaintext matches commitment".into(),
    })
}

async fn get_status(State(state): State<Arc<AppState>>) -> Json<StatusResponse> {
    let prover = state.prover.lock().await;
    let q = state.blob_queue.lock().await;
    let recs = state.step_records.lock().await;
    let now_ts = now();
    let total_blobs: usize = recs.iter().map(|r| r.blobs.len()).sum();
    let latest_step_ts = recs
        .last()
        .map(|r| r.created_at)
        .unwrap_or(prover.genesis_timestamp);
    Json(StatusResponse {
        current_step: prover.step_count,
        pending_blobs: q.len(),
        latest_merkle_root: recs
            .last()
            .map(|r| r.merkle_root.clone())
            .unwrap_or_default(),
        total_blobs_committed: total_blobs,
        chain_age_seconds: now_ts - prover.genesis_timestamp,
        genesis_timestamp: prover.genesis_timestamp,
        latest_step_timestamp: latest_step_ts,
        vdf_iterations_total: (prover.step_count as u64) * (prover.iters as u64),
    })
}

async fn get_step(
    State(state): State<Arc<AppState>>,
    Path(n): Path<usize>,
) -> Json<Option<StepResponse>> {
    let recs = state.step_records.lock().await;
    Json(recs.get(n).map(|r| StepResponse {
        step: r.clone(),
        proof_available: true,
    }))
}

async fn verify(State(state): State<Arc<AppState>>) -> Json<VerifyResponse> {
    let prover = state.prover.lock().await;
    match prover.verify() {
        Ok(_z_out) => Json(VerifyResponse {
            valid: true,
            steps_verified: prover.step_count,
            message: format!("Proof valid through step {}", prover.step_count),
        }),
        Err(e) => {
            crate::metrics::PROOF_VERIFY_FAILURES.inc();
            Json(VerifyResponse {
                valid: false,
                steps_verified: 0,
                message: e,
            })
        }
    }
}

async fn get_chunk(
    State(state): State<Arc<AppState>>,
    Path((n, index)): Path<(usize, usize)>,
) -> Json<Result<ChunkResponse, String>> {
    let recs = state.step_records.lock().await;
    let Some(rec) = recs.get(n) else {
        return Json(Err(format!("step {n} not found")));
    };
    let total = match rec.da_total_chunks {
        Some(t) => t,
        None => return Json(Err("no DA data for this step".into())),
    };
    if index >= total {
        return Json(Err(format!(
            "chunk index {index} out of range (total {total})"
        )));
    }
    let chunk_root = rec.da_chunk_root.clone().unwrap_or_default();

    // Load the requested chunk
    let Some(chunk_data) = state.data.load_chunk(n, index) else {
        return Json(Err(format!("chunk {index} not found on disk")));
    };

    // Rebuild merkle tree from all chunk hashes to generate proof
    let Some(all_chunks) = state.data.load_all_chunks(n, total) else {
        return Json(Err("failed to load chunks for proof generation".into()));
    };
    let chunk_hashes: Vec<[u8; 32]> = all_chunks.iter().map(|c| merkle::sha256(c)).collect();
    let tree = merkle::MerkleTree::build(&chunk_hashes);
    let proof = tree.proof(index);

    // Load KZG proof + eval point if available
    let kzg_proof_hex = state.data.load_kzg_proof(n, index).map(hex::encode);
    let kzg_eval_point_hex = state.data.load_kzg_eval_point(n, index).map(hex::encode);
    let kzg_commitment_hex = rec.kzg_commitment_hex.clone();
    let kzg_vk_hex = rec.kzg_vk_hex.clone();

    Json(Ok(ChunkResponse {
        step_number: n,
        chunk_index: index,
        total_chunks: total,
        data_hex: hex::encode(&chunk_data),
        merkle_proof: MerkleProofResponse {
            leaf_index: proof.leaf_index,
            siblings_hex: proof.siblings.iter().map(hex::encode).collect(),
        },
        chunk_merkle_root: chunk_root,
        kzg_proof_hex,
        kzg_eval_point_hex,
        kzg_commitment_hex,
        kzg_vk_hex,
    }))
}

async fn export_proof(State(state): State<Arc<AppState>>) -> Json<Result<ProofExport, String>> {
    let prover = state.prover.lock().await;
    match prover.compress() {
        Ok((proof_bytes, vk_bytes)) => Json(Ok(ProofExport {
            step_count: prover.step_count,
            genesis_timestamp: prover.genesis_timestamp,
            proof_size_bytes: proof_bytes.len(),
            vk_size_bytes: vk_bytes.len(),
            compressed_proof_hex: hex::encode(&proof_bytes),
            verifier_key_hex: hex::encode(&vk_bytes),
        })),
        Err(e) => Json(Err(e)),
    }
}

async fn metrics_endpoint() -> String {
    crate::metrics::encode_metrics()
}

async fn settlement_status(
    State(state): State<Arc<AppState>>,
) -> Json<SettlementStatusResponse> {
    // Check TTL cache first (avoids O(all_blobs) recomputation on every request)
    {
        let cache = state.settlement_cache.lock().await;
        if let Some((ts, ref cached)) = *cache {
            if ts.elapsed() < std::time::Duration::from_secs(SETTLEMENT_CACHE_TTL_SECS) {
                return Json(cached.clone());
            }
        }
    }

    // Cache stale — recompute. Acquire each lock briefly, then release.
    let (genesis, step_count) = {
        let prover = state.prover.lock().await;
        (prover.genesis_timestamp, prover.step_count)
    };

    let recs_snapshot = {
        let recs = state.step_records.lock().await;
        recs.clone()
    };

    let (statuses, chains, delay_k) = {
        let settlement = state.settlement.lock().await;
        let s = settlement.compute_settlement(&recs_snapshot, &state.node_id);
        let c = settlement.chain_summaries(
            &state.node_id,
            genesis,
            &recs_snapshot,
            Some(&state.node_name),
        );
        (s, c, settlement.settlement_delay_k)
    };

    let settled_count = statuses.iter().filter(|s| s.settled).count();
    let pending_count = statuses.iter().filter(|s| !s.settled).count();

    let recent_settled: Vec<BlobSettlementStatus> = statuses
        .into_iter()
        .filter(|s| s.settled)
        .rev()
        .take(50)
        .collect();

    let response = SettlementStatusResponse {
        local_node_id: state.node_id.clone(),
        local_chain_height: step_count,
        known_chains: chains,
        settled_blob_count: settled_count,
        pending_blob_count: pending_count,
        settlement_delay_k: delay_k,
        recent_settled,
    };

    // Update cache
    {
        let mut cache = state.settlement_cache.lock().await;
        *cache = Some((std::time::Instant::now(), response.clone()));
    }

    Json(response)
}

async fn p2p_status(State(state): State<Arc<AppState>>) -> Json<P2pStatusResponse> {
    let stats = state.p2p_stats.lock().await;
    let settlement = state.settlement.lock().await;
    Json(P2pStatusResponse {
        node_id: state.node_id.clone(),
        node_name: state.node_name.clone(),
        connected_peers: stats.connected_peers,
        known_chains: settlement.remote_chains.len(),
        gossip_blobs_sent: stats.blobs_sent,
        gossip_blobs_received: stats.blobs_received,
        gossip_steps_sent: stats.steps_sent,
        gossip_steps_received: stats.steps_received,
    })
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
