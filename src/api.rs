use axum::{
    extract::{Path, State},
    routing::{get, post},
    Json, Router,
};
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::merkle;
use crate::persist::DataDir;
use crate::prover::ProverState;
use crate::types::*;

pub struct AppState {
    pub prover: Mutex<ProverState>,
    pub blob_queue: Mutex<Vec<Blob>>,
    pub step_records: Mutex<Vec<StepRecord>>,
    pub data: DataDir,
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/blob", post(submit_blob))
        .route("/status", get(get_status))
        .route("/step/{n}", get(get_step))
        .route("/verify", get(verify))
        .route("/proof/export", get(export_proof))
        .route("/step/{n}/chunk/{index}", get(get_chunk))
        .with_state(state)
}

async fn submit_blob(
    State(state): State<Arc<AppState>>,
    Json(sub): Json<BlobSubmission>,
) -> Json<BlobResponse> {
    let hash = hex::encode(merkle::sha256(sub.data.as_bytes()));
    let blob = Blob {
        sequencer_id: sub.sequencer_id,
        data: sub.data,
        received_at: now(),
    };
    let mut q = state.blob_queue.lock().await;
    let pos = q.len();
    q.push(blob);
    Json(BlobResponse {
        blob_hash: hash,
        queue_position: pos,
    })
}

async fn get_status(State(state): State<Arc<AppState>>) -> Json<StatusResponse> {
    let prover = state.prover.lock().await;
    let q = state.blob_queue.lock().await;
    let recs = state.step_records.lock().await;
    let now_ts = now();
    let total_blobs: usize = recs.iter().map(|r| r.blobs.len()).sum();
    let latest_step_ts = recs.last().map(|r| r.created_at).unwrap_or(prover.genesis_timestamp);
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
        vdf_iterations_total: (prover.step_count as u64) * (crate::prover::ITERS_PER_STEP as u64),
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
        Err(e) => Json(VerifyResponse {
            valid: false,
            steps_verified: 0,
            message: e,
        }),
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
        return Json(Err(format!("chunk index {index} out of range (total {total})")));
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

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
