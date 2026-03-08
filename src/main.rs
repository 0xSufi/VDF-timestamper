mod api;
mod circuit;
mod crypto;
mod erasure;
mod merkle;
mod persist;
mod prover;
mod types;

use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

use api::AppState;
use persist::DataDir;
use prover::ProverState;
use types::{Blob, StepRecord};

const DATA_PATH: &str = "data";

#[tokio::main]
async fn main() {
    println!("=== VDF Timestamping Server ===\n");

    let data = DataDir::open(DATA_PATH);

    // Try to recover from disk, otherwise fresh start
    let (prover, recovered_records) = match ProverState::recover(&data) {
        Some((p, recs)) => (p, recs),
        None => {
            println!("Starting fresh chain.");
            let p = ProverState::setup();
            data.save_chain_state(&p.chain_state())
                .expect("failed to save initial state");
            (p, vec![])
        }
    };

    let state = Arc::new(AppState {
        prover: Mutex::new(prover),
        blob_queue: Mutex::new(Vec::new()),
        step_records: Mutex::new(recovered_records),
        data: DataDir::open(DATA_PATH),
    });

    // Background step loop
    let s = state.clone();
    tokio::spawn(async move { step_loop(s).await });

    let addr = "0.0.0.0:3333";
    println!("Listening on {addr}");
    println!("  POST /blob                — submit plaintext blob");
    println!("  POST /blob/encrypted      — submit encrypted blob");
    println!("  POST /reveal              — reveal encryption key");
    println!("  GET  /status              — current state");
    println!("  GET  /step/{{n}}            — step details");
    println!("  GET  /verify              — verify proof chain");
    println!("  GET  /proof/export        — download compressed proof");
    println!("  GET  /step/{{n}}/chunk/{{i}} — DA chunk + merkle proof\n");

    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, api::router(state)).await.unwrap();
}

async fn step_loop(state: Arc<AppState>) {
    let interval = Duration::from_secs(10);
    loop {
        tokio::time::sleep(interval).await;

        let blobs: Vec<Blob> = {
            let mut q = state.blob_queue.lock().await;
            if q.is_empty() {
                continue;
            }
            std::mem::take(&mut *q)
        };

        println!("Step: processing {} blobs...", blobs.len());

        let mut leaf_hashes: Vec<[u8; 32]> = blobs
            .iter()
            .map(|b| merkle::sha256(b.data.as_bytes()))
            .collect();
        let root = merkle::merkle_root(&mut leaf_hashes);

        let mut prover = state.prover.lock().await;
        match prover.prove_step(&root) {
            Ok(()) => {
                let step_num = prover.step_count - 1;

                // Erasure-encode the blob batch for data availability
                let blob_bytes = serde_json::to_vec(&blobs).expect("serialize blobs");
                let original_len = blob_bytes.len();
                let chunks = erasure::encode(&blob_bytes);
                let chunk_hashes: Vec<[u8; 32]> =
                    chunks.iter().map(|c| merkle::sha256(c)).collect();
                let chunk_tree = merkle::MerkleTree::build(&chunk_hashes);
                let chunk_root = chunk_tree.root();

                // Save chunks to disk
                if let Err(e) = state.data.save_chunks(step_num, &chunks) {
                    eprintln!("Failed to save chunks: {e}");
                }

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
                };

                // Persist to disk
                if let Err(e) = state.data.append_step_record(&record) {
                    eprintln!("Failed to save step record: {e}");
                }
                if let Err(e) = state.data.save_chain_state(&prover.chain_state()) {
                    eprintln!("Failed to save chain state: {e}");
                }

                state.step_records.lock().await.push(record);
                println!(
                    "Step {} done — {} blobs committed, {} DA chunks.\n",
                    prover.step_count,
                    blobs.len(),
                    chunks.len()
                );
            }
            Err(e) => {
                eprintln!("Step failed: {e}");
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
