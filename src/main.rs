mod api;
mod circuit;
mod crypto;
mod erasure;
mod kzg_da;
mod merkle;
mod metrics;
mod persist;
mod prover;
mod rate_limit;
mod timelock;
mod types;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tracing::{error, info};

use api::AppState;
use persist::DataDir;
use prover::ProverState;
use types::{Blob, StepRecord};

const DATA_PATH: &str = "data";

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    info!("=== VDF Timestamping Server ===");

    let data = DataDir::open(DATA_PATH);

    // Try to recover from disk, otherwise fresh start
    let (prover, recovered_records) = match ProverState::recover(&data) {
        Some((p, recs)) => (p, recs),
        None => {
            info!("Starting fresh chain");
            let p = ProverState::setup();
            data.save_chain_state(&p.chain_state())
                .expect("failed to save initial state");
            (p, vec![])
        }
    };

    let kzg_params = kzg_da::KzgParams::setup();

    let state = Arc::new(AppState {
        prover: Mutex::new(prover),
        blob_queue: Mutex::new(Vec::new()),
        step_records: Mutex::new(recovered_records),
        data: data.clone(),
        rate_limiter: rate_limit::RateLimiter::new(
            std::env::var("RATE_LIMIT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(100),
        ),
        kzg_params,
    });

    // Background step loop
    let s = state.clone();
    tokio::spawn(async move { step_loop(s).await });

    // Background tlock auto-decrypt loop (polls drand beacon)
    let s = state.clone();
    tokio::spawn(async move { timelock::auto_decrypt_loop(s).await });

    let addr = "0.0.0.0:3333";
    info!(addr, "Listening");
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

    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            error!(addr, error = %e, "Failed to bind — is another instance running?");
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

async fn step_loop(state: Arc<AppState>) {
    let interval = Duration::from_secs(
        std::env::var("STEP_INTERVAL")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(10),
    );
    loop {
        tokio::time::sleep(interval).await;

        let blobs: Vec<Blob> = {
            let mut q = state.blob_queue.lock().await;
            if q.is_empty() {
                continue;
            }
            std::mem::take(&mut *q)
        };

        info!(count = blobs.len(), "Processing blobs");
        metrics::BLOB_QUEUE_LENGTH.set(0);

        let mut leaf_hashes: Vec<[u8; 32]> = blobs
            .iter()
            .map(|b| merkle::sha256(b.data.as_bytes()))
            .collect();
        let root = merkle::merkle_root(&mut leaf_hashes);

        let mut prover = state.prover.lock().await;
        let step_start = std::time::Instant::now();
        match prover.prove_step(&root) {
            Ok(()) => {
                metrics::VDF_STEP_DURATION.observe(step_start.elapsed().as_secs_f64());
                metrics::STEPS_TOTAL.inc();
                metrics::BLOBS_COMMITTED.inc_by(blobs.len() as u64);

                let step_num = prover.step_count - 1;

                // KZG erasure-encode the blob batch for data availability
                let blob_bytes = serde_json::to_vec(&blobs).expect("serialize blobs");
                let original_len = blob_bytes.len();
                let encoded = match state.kzg_params.encode(&blob_bytes) {
                    Ok(e) => e,
                    Err(e) => {
                        error!(error = %e, "KZG encode failed, falling back to RS");
                        // Fallback to old RS encoding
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
                        };
                        if let Err(e) =
                            state.data.save_step_atomic(&prover.chain_state(), &record)
                        {
                            error!(error = %e, "Failed to persist step");
                        }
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
                };

                // Atomic persist: chain state + step record in one sled batch
                if let Err(e) = state.data.save_step_atomic(&prover.chain_state(), &record) {
                    error!(error = %e, "Failed to persist step atomically");
                }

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
                let mut returned = blobs;
                returned.append(&mut *q);
                *q = returned;
            }
        }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
