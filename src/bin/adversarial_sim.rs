#![allow(dead_code, non_snake_case)]
//! Adversarial Simulation for the VDF Timestamper
//!
//! Demonstrates a sealed-bid auction use case with 50 honest bidders
//! and 5 concurrent adversarial agents, followed by a throughput stress test.
//!
//! Usage: cargo build --release && ./target/release/adversarial_sim

use std::sync::OnceLock;

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use rand::{Rng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Mutex};

const SERVER_BIN: &str = "./target/release/vdf-timestamper";
const DEFAULT_URL: &str = "http://localhost:3333";
const NUM_BIDDERS: usize = 50;

/// Data directory for servers started over SSH, relative to ~/vdf-timestamper.
/// Wiped on every restart, so it must not be the server's default ("data").
const REMOTE_DATA_DIR: &str = "adversarial-sim-data";

static BASE_URL: OnceLock<String> = OnceLock::new();

fn base_url() -> &'static str {
    BASE_URL.get().map(|s| s.as_str()).unwrap_or(DEFAULT_URL)
}

// ─── ANSI colors ────────────────────────────────────────────────────────────

const BOLD: &str = "\x1b[1m";
const GREEN: &str = "\x1b[32m";
const RED: &str = "\x1b[31m";
const YELLOW: &str = "\x1b[33m";
const CYAN: &str = "\x1b[36m";
const DIM: &str = "\x1b[2m";
const RST: &str = "\x1b[0m";

// ─── API types (mirrors server's types.rs, client-side only) ────────────────

#[derive(Serialize)]
struct EncryptedBlobSub {
    sequencer_id: String,
    ciphertext_hex: String,
    nonce_hex: String,
    commitment_hex: String,
}

#[derive(Serialize)]
struct PlaintextBlobSub {
    sequencer_id: String,
    data: String,
}

#[derive(Deserialize)]
struct BlobResp {
    blob_hash: String,
queue_position: usize,
}

#[derive(Deserialize)]
struct StatusResp {
    current_step: usize,
pending_blobs: usize,
    total_blobs_committed: usize,
}

#[derive(Deserialize)]
struct StepResp {
    step: StepRecord,
proof_available: bool,
}

#[derive(Deserialize, Clone)]
struct StepRecord {
step_number: usize,
    blobs: Vec<BlobRecord>,
merkle_root: String,
    da_total_chunks: Option<usize>,
    da_chunk_root: Option<String>,
}

#[derive(Deserialize, Clone)]
struct BlobRecord {
    data: String,
    encrypted: bool,
nonce_hex: Option<String>,
    commitment_hex: Option<String>,
}

#[derive(Deserialize)]
struct ChunkResp {
step_number: usize,
chunk_index: usize,
total_chunks: usize,
    data_hex: String,
    merkle_proof: MerkleProofResp,
    chunk_merkle_root: String,
    kzg_proof_hex: Option<String>,
}

#[derive(Deserialize)]
struct MerkleProofResp {
    leaf_index: usize,
    siblings_hex: Vec<String>,
}

#[derive(Deserialize)]
struct VerifyResp {
    valid: bool,
    steps_verified: usize,
}

#[derive(Deserialize)]
struct RevealResp {
    valid: bool,
plaintext: Option<String>,
}

#[derive(Deserialize)]
struct ProofExportResp {
    step_count: usize,
    proof_size_bytes: usize,
    vk_size_bytes: usize,
}

// Wrapper for chunk endpoint which returns Result
#[derive(Deserialize)]
#[serde(untagged)]
enum ChunkResult {
    Ok { Ok: ChunkResp },
Err { Err: String },
}

// ─── Simulation state ───────────────────────────────────────────────────────

struct BidderState {
    bidder_id: usize,
    bid_amount: u32,
    key: [u8; 32],
    nonce: [u8; 12],
    ciphertext_hex: String,
    commitment_hex: String,
    plaintext: String,
    blob_hash: Option<String>,
    submitted_step: Option<usize>,
    reveal_verified: bool,
}

enum AttackResult {
    FrontRunner {
        blobs_examined: usize,
        info_leaked: bool,
        detail: String,
    },
    DoSFlooder {
        total_sent: usize,
        accepted: usize,
        rejected_429: usize,
        detail: String,
    },
    LateBidder {
        submitted_step: Option<usize>,
        cutoff_step: usize,
        provably_late: bool,
        detail: String,
    },
    Equivocation {
        fetches: usize,
        mismatches: usize,
        detail: String,
    },
    DAVerifier {
        chunks_checked: usize,
        merkle_valid: usize,
        merkle_invalid: usize,
        kzg_present: usize,
        detail: String,
    },
}

struct StressResult {
    concurrency: usize,
    total_requests: usize,
    accepted: usize,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    wall_secs: f64,
    rps: f64,
    mbps: f64,
    bytes_sent: usize,
}

// ─── Crypto helpers ─────────────────────────────────────────────────────────

fn generate_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    key
}

fn encrypt_aes(key: &[u8; 32], plaintext: &[u8]) -> (Vec<u8>, [u8; 12]) {
    let cipher = Aes256Gcm::new(key.into());
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher.encrypt(nonce, plaintext).expect("encryption failed");
    (ciphertext, nonce_bytes)
}

fn sha256_hash(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Client-side merkle proof verification (mirrors src/merkle.rs MerkleProof::verify)
fn verify_merkle_proof(leaf_hash: &[u8; 32], proof: &MerkleProofResp, root_hex: &str) -> bool {
    let mut hash = *leaf_hash;
    let mut idx = proof.leaf_index;

    for sibling_hex in &proof.siblings_hex {
        let sibling = match hex::decode(sibling_hex) {
            Ok(b) if b.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&b);
                arr
            }
            _ => return false,
        };
        let mut buf = [0u8; 64];
        if idx % 2 == 0 {
            buf[..32].copy_from_slice(&hash);
            buf[32..].copy_from_slice(&sibling);
        } else {
            buf[..32].copy_from_slice(&sibling);
            buf[32..].copy_from_slice(&hash);
        }
        hash = sha256_hash(&buf);
        idx /= 2;
    }

    hex::encode(hash) == root_hex
}

// ─── Server lifecycle ───────────────────────────────────────────────────────

/// Throwaway data directory for locally started servers, unique to this process.
/// Wiped on every start, so it must never be a real server's data directory.
fn local_data_dir() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("vdf-adversarial-sim-{}", std::process::id()))
}

fn start_server(rate_limit: usize, step_interval: u64) -> Child {
    let data_dir = local_data_dir();
    let _ = std::fs::remove_dir_all(&data_dir);
    Command::new(SERVER_BIN)
        .arg("--data-path")
        .arg(&data_dir)
        .env("RATE_LIMIT", rate_limit.to_string())
        .env("STEP_INTERVAL", step_interval.to_string())
        .env("VDF_ITERS", "1024")
        .env("RUST_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("Failed to start server binary")
}

async fn wait_for_ready(timeout: Duration) {
    let client = reqwest::Client::new();
    let deadline = Instant::now() + timeout;
    loop {
        if Instant::now() > deadline {
            panic!("Server did not become ready within {:?}", timeout);
        }
        if let Ok(resp) = client.get(format!("{}/status", base_url())).send().await {
            if resp.status().is_success() {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

fn kill_server(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

async fn fetch_status(client: &reqwest::Client) -> StatusResp {
    for attempt in 0..10 {
        match client.get(format!("{}/status", base_url())).send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(s) = resp.json::<StatusResp>().await {
                    return s;
                }
            }
            _ => {}
        }
        if attempt < 9 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    panic!("Could not fetch /status after 10 retries");
}

// ─── Phase 1: Sealed-bid auction ────────────────────────────────────────────

async fn run_auction(client: &reqwest::Client) -> Vec<BidderState> {
    let mut bidders = Vec::with_capacity(NUM_BIDDERS);

    // Generate bidders
    for i in 0..NUM_BIDDERS {
        let bid_amount = rand::thread_rng().gen_range(100..=1000);
        let plaintext = format!("BID:${}:bidder-{}", bid_amount, i);
        let key = generate_key();
        let (ciphertext, nonce) = encrypt_aes(&key, plaintext.as_bytes());
        let commitment = hex::encode(sha256_hash(plaintext.as_bytes()));
        bidders.push(BidderState {
            bidder_id: i,
            bid_amount,
            key,
            nonce,
            ciphertext_hex: hex::encode(&ciphertext),
            commitment_hex: commitment,
            plaintext,
            blob_hash: None,
            submitted_step: None,
            reveal_verified: false,
        });
    }

    // Submit all bids concurrently
    let submissions: Vec<_> = bidders
        .iter()
        .map(|b| {
            let client = client.clone();
            let sub = EncryptedBlobSub {
                sequencer_id: format!("bidder-{}", b.bidder_id),
                ciphertext_hex: b.ciphertext_hex.clone(),
                nonce_hex: hex::encode(b.nonce),
                commitment_hex: b.commitment_hex.clone(),
            };
            tokio::spawn(async move {
                let resp = client
                    .post(format!("{}/blob/encrypted", base_url()))
                    .json(&sub)
                    .send()
                    .await;
                match resp {
                    Ok(r) if r.status().is_success() => r.json::<BlobResp>().await.ok(),
                    _ => None,
                }
            })
        })
        .collect();

    for (i, handle) in submissions.into_iter().enumerate() {
        if let Ok(Some(resp)) = handle.await {
            bidders[i].blob_hash = Some(resp.blob_hash);
        }
    }

    let submitted = bidders.iter().filter(|b| b.blob_hash.is_some()).count();
    println!("  {CYAN}...{RST} {submitted}/{NUM_BIDDERS} bids submitted");

    // Wait for all bids to be committed
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if Instant::now() > deadline {
            println!("  {YELLOW}WARN{RST} Timed out waiting for bids to commit");
            break;
        }
        if let Ok(resp) = client.get(format!("{}/status", base_url())).send().await {
            if let Ok(status) = resp.json::<StatusResp>().await {
                if status.total_blobs_committed >= submitted {
                    println!(
                        "  {CYAN}...{RST} All bids committed in {} step(s)",
                        status.current_step
                    );
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    // Determine which step each bid landed in
    let status: StatusResp = client
        .get(format!("{}/status", base_url()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    for step_num in 0..status.current_step {
        if let Ok(resp) = client
            .get(format!("{}/step/{step_num}", base_url()))
            .send()
            .await
        {
            if let Ok(sr) = resp.json::<StepResp>().await {
                for blob in &sr.step.blobs {
                    if let Some(ref commit) = blob.commitment_hex {
                        for bidder in bidders.iter_mut() {
                            if &bidder.commitment_hex == commit && bidder.submitted_step.is_none() {
                                bidder.submitted_step = Some(step_num);
                            }
                        }
                    }
                }
            }
        }
    }

    // Reveal all bids
    let mut reveals_ok = 0usize;
    for bidder in bidders.iter_mut() {
        let step = match bidder.submitted_step {
            Some(s) => s,
            None => continue,
        };

        // Find blob_index within that step
        let step_resp: StepResp = match client
            .get(format!("{}/step/{step}", base_url()))
            .send()
            .await
        {
            Ok(r) => match r.json().await {
                Ok(sr) => sr,
                Err(_) => continue,
            },
            Err(_) => continue,
        };

        let blob_index = step_resp
            .step
            .blobs
            .iter()
            .position(|b| b.commitment_hex.as_deref() == Some(&bidder.commitment_hex));

        if let Some(idx) = blob_index {
            let reveal_req = serde_json::json!({
                "step_number": step,
                "blob_index": idx,
                "key_hex": hex::encode(bidder.key),
            });
            if let Ok(resp) = client
                .post(format!("{}/reveal", base_url()))
                .json(&reveal_req)
                .send()
                .await
            {
                if let Ok(reveal) = resp.json::<RevealResp>().await {
                    bidder.reveal_verified = reveal.valid;
                    if reveal.valid {
                        reveals_ok += 1;
                    }
                }
            }
        }
    }

    println!("  {CYAN}...{RST} {reveals_ok}/{NUM_BIDDERS} reveals verified");
    bidders
}

// ─── Phase 2: Adversarial agents ────────────────────────────────────────────

async fn front_runner(client: reqwest::Client, tx: mpsc::Sender<AttackResult>) {
    let mut blobs_examined = 0usize;
    let mut info_leaked = false;

    // Wait for at least 1 step
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        if Instant::now() > deadline {
            break;
        }
        if let Ok(resp) = client.get(format!("{}/status", base_url())).send().await {
            if let Ok(s) = resp.json::<StatusResp>().await {
                if s.current_step > 0 {
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    // Examine all committed steps
    let status: StatusResp = client
        .get(format!("{}/status", base_url()))
        .send()
        .await
        .unwrap_or_else(|_| panic!("front_runner: can't reach server"))
        .json()
        .await
        .unwrap();

    for step_num in 0..status.current_step {
        if let Ok(resp) = client
            .get(format!("{}/step/{step_num}", base_url()))
            .send()
            .await
        {
            if let Ok(sr) = resp.json::<StepResp>().await {
                for blob in &sr.step.blobs {
                    if blob.encrypted {
                        blobs_examined += 1;
                        // Try to find plaintext in ciphertext bytes
                        // AES-GCM is IND-CCA2: ciphertext reveals nothing
                        if let Ok(ct_bytes) = hex::decode(&blob.data) {
                            let as_str = String::from_utf8_lossy(&ct_bytes);
                            if as_str.contains("BID:$") {
                                info_leaked = true;
                            }
                        }
                        // Commitment is SHA256 — one-way, can't reverse to bid value
                    }
                }
            }
        }
    }

    let _ = tx
        .send(AttackResult::FrontRunner {
            blobs_examined,
            info_leaked,
            detail: if info_leaked {
                "VULNERABLE: plaintext visible in ciphertext".into()
            } else {
                format!("{blobs_examined} encrypted blobs examined, 0 plaintext leaks")
            },
        })
        .await;
}

async fn dos_flooder(client: reqwest::Client, tx: mpsc::Sender<AttackResult>) {
    let total_to_send = 200usize;
    let accepted = Arc::new(AtomicUsize::new(0));
    let rejected_429 = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::with_capacity(total_to_send);
    for i in 0..total_to_send {
        let c = client.clone();
        let acc = accepted.clone();
        let rej = rejected_429.clone();
        handles.push(tokio::spawn(async move {
            let sub = PlaintextBlobSub {
                sequencer_id: format!("dos-{i}"),
                data: format!("flood-{i}"),
            };
            if let Ok(resp) = c
                .post(format!("{}/blob", base_url()))
                .json(&sub)
                .send()
                .await
            {
                match resp.status().as_u16() {
                    200 => {
                        acc.fetch_add(1, Ordering::Relaxed);
                    }
                    429 => {
                        rej.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
            }
        }));
    }
    for h in handles {
        let _ = h.await;
    }

    let acc = accepted.load(Ordering::Relaxed);
    let rej = rejected_429.load(Ordering::Relaxed);
    let rate_limit_active = rej > 0;
    let detail = if rate_limit_active {
        format!("{acc}/{total_to_send} accepted, {rej} rate-limited (429)")
    } else if acc == total_to_send {
        format!("{acc}/{total_to_send} accepted — rate limit disabled on server")
    } else {
        format!("{acc}/{total_to_send} accepted, {rej} rate-limited (429)")
    };
    let _ = tx
        .send(AttackResult::DoSFlooder {
            total_sent: total_to_send,
            accepted: acc,
            rejected_429: rej,
            detail,
        })
        .await;
}

async fn late_bidder(client: reqwest::Client, cutoff_step: usize, tx: mpsc::Sender<AttackResult>) {
    // Wait until cutoff step is committed
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        if Instant::now() > deadline {
            let _ = tx
                .send(AttackResult::LateBidder {
                    submitted_step: None,
                    cutoff_step,
                    provably_late: false,
                    detail: "Timed out waiting for cutoff step".into(),
                })
                .await;
            return;
        }
        if let Ok(resp) = client.get(format!("{}/status", base_url())).send().await {
            if let Ok(s) = resp.json::<StatusResp>().await {
                if s.current_step > cutoff_step {
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    // Submit a late bid
    let bid = "BID:$9999:late-attacker";
    let key = generate_key();
    let (ct, nonce) = encrypt_aes(&key, bid.as_bytes());
    let commitment = hex::encode(sha256_hash(bid.as_bytes()));

    let sub = EncryptedBlobSub {
        sequencer_id: "late-attacker".into(),
        ciphertext_hex: hex::encode(&ct),
        nonce_hex: hex::encode(nonce),
        commitment_hex: commitment.clone(),
    };

    // Retry submission — may need to wait for rate limit window to refresh
    let mut submitted = false;
    for attempt in 0..30 {
        if let Ok(resp) = client
            .post(format!("{}/blob/encrypted", base_url()))
            .json(&sub)
            .send()
            .await
        {
            if resp.status().is_success() {
                submitted = true;
                break;
            }
        }
        // Exponential backoff: 1s, 2s, 3s... up to 5s
        tokio::time::sleep(Duration::from_secs((attempt + 1).min(5))).await;
    }

    if !submitted {
        let _ = tx
            .send(AttackResult::LateBidder {
                submitted_step: None,
                cutoff_step,
                provably_late: false,
                detail: "Could not submit late bid (rate-limited)".into(),
            })
            .await;
        return;
    }

    // Also submit a plaintext trigger blob to ensure the step loop fires
    for _ in 0..5 {
        let trigger = PlaintextBlobSub {
            sequencer_id: "late-trigger".into(),
            data: "trigger-step".into(),
        };
        if let Ok(resp) = client
            .post(format!("{}/blob", base_url()))
            .json(&trigger)
            .send()
            .await
        {
            if resp.status().is_success() {
                break;
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }

    // Wait for the step loop to commit it (STEP_INTERVAL + proving time)
    tokio::time::sleep(Duration::from_secs(12)).await;

    let status: StatusResp = client
        .get(format!("{}/status", base_url()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let mut submitted_step = None;
    for s in 0..status.current_step {
        if let Ok(resp) = client.get(format!("{}/step/{s}", base_url())).send().await {
            if let Ok(sr) = resp.json::<StepResp>().await {
                if sr
                    .step
                    .blobs
                    .iter()
                    .any(|b| b.commitment_hex.as_deref() == Some(commitment.as_str()))
                {
                    submitted_step = Some(s);
                }
            }
        }
    }

    let provably_late = submitted_step.map_or(false, |s| s > cutoff_step);
    let detail = match submitted_step {
        Some(s) => format!(
            "Bid in step {s}, cutoff was {cutoff_step}. {}",
            if provably_late {
                "VDF proves this bid was late."
            } else {
                "WARNING: bid landed before cutoff!"
            }
        ),
        None => "Late bid was not committed (possibly rate-limited)".into(),
    };

    let _ = tx
        .send(AttackResult::LateBidder {
            submitted_step,
            cutoff_step,
            provably_late,
            detail,
        })
        .await;
}

async fn equivocation_checker(client: reqwest::Client, tx: mpsc::Sender<AttackResult>) {
    let mut total_fetches = 0usize;
    let mut mismatches = 0usize;
    let num_fetchers = 5;

    // Wait for at least 1 step
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut max_step = 0usize;
    loop {
        if Instant::now() > deadline {
            break;
        }
        if let Ok(resp) = client.get(format!("{}/status", base_url())).send().await {
            if let Ok(s) = resp.json::<StatusResp>().await {
                max_step = s.current_step;
                if max_step > 0 {
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    for step_num in 0..max_step {
        // Fetch the same step N times concurrently
        let mut handles = Vec::new();
        for _ in 0..num_fetchers {
            let c = client.clone();
            handles.push(tokio::spawn(async move {
                match c.get(format!("{}/step/{step_num}", base_url())).send().await {
                    Ok(r) => r.text().await.ok(),
                    Err(_) => None,
                }
            }));
        }
        let mut responses = Vec::new();
        for h in handles {
            if let Ok(Some(text)) = h.await {
                total_fetches += 1;
                responses.push(text);
            }
        }
        if responses.len() >= 2 {
            let first = &responses[0];
            for r in &responses[1..] {
                if r != first {
                    mismatches += 1;
                }
            }
        }

        // Also check chunk consistency
        if let Ok(resp) = client
            .get(format!("{}/step/{step_num}", base_url()))
            .send()
            .await
        {
            if let Ok(sr) = resp.json::<StepResp>().await {
                if sr.step.da_total_chunks.unwrap_or(0) > 0 {
                    let mut chunk_handles = Vec::new();
                    for _ in 0..num_fetchers {
                        let c = client.clone();
                        chunk_handles.push(tokio::spawn(async move {
                            match c.get(format!("{}/step/{step_num}/chunk/0", base_url())).send().await {
                                Ok(r) => r.text().await.ok(),
                                Err(_) => None,
                            }
                        }));
                    }
                    let mut chunk_resps = Vec::new();
                    for h in chunk_handles {
                        if let Ok(Some(text)) = h.await {
                            total_fetches += 1;
                            chunk_resps.push(text);
                        }
                    }
                    if chunk_resps.len() >= 2 {
                        let first = &chunk_resps[0];
                        for r in &chunk_resps[1..] {
                            if r != first {
                                mismatches += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    let _ = tx
        .send(AttackResult::Equivocation {
            fetches: total_fetches,
            mismatches,
            detail: format!(
                "{total_fetches} concurrent fetches, {mismatches} inconsistencies"
            ),
        })
        .await;
}

async fn da_verifier(client: reqwest::Client, tx: mpsc::Sender<AttackResult>) {
    let mut chunks_checked = 0usize;
    let mut merkle_valid = 0usize;
    let mut merkle_invalid = 0usize;
    let mut kzg_present = 0usize;

    // Wait for at least 1 step
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut max_step = 0usize;
    loop {
        if Instant::now() > deadline {
            break;
        }
        if let Ok(resp) = client.get(format!("{}/status", base_url())).send().await {
            if let Ok(s) = resp.json::<StatusResp>().await {
                max_step = s.current_step;
                if max_step > 0 {
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    for step_num in 0..max_step {
        let sr: StepResp = match client
            .get(format!("{}/step/{step_num}", base_url()))
            .send()
            .await
        {
            Ok(r) => match r.json().await {
                Ok(sr) => sr,
                Err(_) => continue,
            },
            Err(_) => continue,
        };

        let total = sr.step.da_total_chunks.unwrap_or(0);
        let chunk_root = sr.step.da_chunk_root.unwrap_or_default();
        if total == 0 || chunk_root.is_empty() {
            continue;
        }

        // Sample up to 8 random chunks
        let indices: Vec<usize> = if total <= 8 {
            (0..total).collect()
        } else {
            let mut rng = rand::thread_rng();
            let mut all: Vec<usize> = (0..total).collect();
            // Fisher-Yates partial shuffle
            for i in 0..8 {
                let j = rng.gen_range(i..all.len());
                all.swap(i, j);
            }
            all.truncate(8);
            all
        };

        for idx in indices {
            let resp = match client
                .get(format!("{}/step/{step_num}/chunk/{idx}", base_url()))
                .send()
                .await
            {
                Ok(r) => r,
                Err(_) => continue,
            };

            if let Ok(val) = resp.json::<serde_json::Value>().await {
                // Response is {"Ok": {chunk fields...}} or {"Err": "..."}
                let chunk_val = val.get("Ok").unwrap_or(&val);
                if let Ok(cr) = serde_json::from_value::<ChunkResp>(chunk_val.clone()) {
                    chunks_checked += 1;
                    let chunk_data = hex::decode(&cr.data_hex).unwrap_or_default();
                    let leaf_hash = sha256_hash(&chunk_data);

                    if verify_merkle_proof(&leaf_hash, &cr.merkle_proof, &cr.chunk_merkle_root) {
                        merkle_valid += 1;
                    } else {
                        merkle_invalid += 1;
                    }

                    if cr.kzg_proof_hex.is_some() {
                        kzg_present += 1;
                    }
                }
            }
        }
    }

    let _ = tx
        .send(AttackResult::DAVerifier {
            chunks_checked,
            merkle_valid,
            merkle_invalid,
            kzg_present,
            detail: format!(
                "{chunks_checked} chunks: {merkle_valid} merkle OK, {merkle_invalid} FAIL, {kzg_present} with KZG"
            ),
        })
        .await;
}

// ─── Phase 3: Throughput stress test ────────────────────────────────────────

async fn run_stress_test(client: &reqwest::Client) -> Vec<StressResult> {
    let levels = [10, 50, 100, 500, 1000, 2000, 5000];
    let requests_per_level = 5000usize;
    let mut results = Vec::new();

    // Generate a 32 KB payload once, reuse for all requests
    let heavy_payload: String = (0..32768).map(|_| 'X').collect();

    for &concurrency in &levels {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency));
        let latencies = Arc::new(Mutex::new(Vec::with_capacity(requests_per_level)));
        let accepted = Arc::new(AtomicUsize::new(0));
        let bytes_sent = Arc::new(AtomicUsize::new(0));
        let errors = Arc::new(AtomicUsize::new(0));

        let wall_start = Instant::now();
        let mut handles = Vec::with_capacity(requests_per_level);
        for i in 0..requests_per_level {
            let permit = semaphore.clone().acquire_owned().await.unwrap();
            let c = client.clone();
            let lats = latencies.clone();
            let acc = accepted.clone();
            let bs = bytes_sent.clone();
            let errs = errors.clone();
            let payload = heavy_payload.clone();

            handles.push(tokio::spawn(async move {
                let start = Instant::now();
                let sub = PlaintextBlobSub {
                    sequencer_id: format!("stress-{i}"),
                    data: payload,
                };
                let body_size = sub.data.len() + sub.sequencer_id.len() + 40; // ~JSON overhead
                match c
                    .post(format!("{}/blob", base_url()))
                    .json(&sub)
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        acc.fetch_add(1, Ordering::Relaxed);
                        bs.fetch_add(body_size, Ordering::Relaxed);
                    }
                    Ok(_resp) => {
                        // Server returned non-2xx
                    }
                    Err(_) => {
                        errs.fetch_add(1, Ordering::Relaxed);
                    }
                }
                lats.lock().await.push(start.elapsed().as_secs_f64() * 1000.0);
                drop(permit);
            }));
        }

        for h in handles {
            let _ = h.await;
        }
        let wall_secs = wall_start.elapsed().as_secs_f64();

        let mut lats = latencies.lock().await;
        lats.sort_by(|a, b| a.partial_cmp(b).unwrap());

        let acc = accepted.load(Ordering::Relaxed);
        let err_count = errors.load(Ordering::Relaxed);
        let sent_bytes = bytes_sent.load(Ordering::Relaxed);
        let rps = if wall_secs > 0.0 { acc as f64 / wall_secs } else { 0.0 };
        let mbps = if wall_secs > 0.0 {
            sent_bytes as f64 / wall_secs / 1024.0 / 1024.0
        } else {
            0.0
        };

        results.push(StressResult {
            concurrency,
            total_requests: requests_per_level,
            accepted: acc,
            p50_ms: percentile(&lats, 50),
            p95_ms: percentile(&lats, 95),
            p99_ms: percentile(&lats, 99),
            wall_secs,
            rps,
            mbps,
            bytes_sent: sent_bytes,
        });

        print!(
            "  {CYAN}...{RST} c={:<5} {:.1}s  p50={:.1}ms  p99={:.1}ms  {}/{} accepted  {:.0} req/s  {:.1} MB/s",
            concurrency, wall_secs,
            results.last().unwrap().p50_ms,
            results.last().unwrap().p99_ms,
            acc, requests_per_level, rps, mbps,
        );
        if err_count > 0 {
            print!("  ({} conn errors)", err_count);
        }
        println!();
    }

    results
}

// ─── Phase 4: Sustained load + step production measurement ──────────────────

struct SustainedResult {
    duration_secs: f64,
    blobs_submitted: usize,
    blobs_accepted: usize,
    bytes_sent: usize,
    steps_before: usize,
    steps_after: usize,
    steps_produced: usize,
    da_chunks_verified: usize,
    da_chunks_valid: usize,
    avg_step_blobs: f64,
    queue_samples: Vec<usize>,
}

async fn run_sustained_load(client: &reqwest::Client, duration: Duration) -> SustainedResult {
    // Get initial step count
    let status_before = fetch_status(client).await;
    let steps_before = status_before.current_step;

    let concurrency = 100;
    let blob_size = 48 * 1024; // 48 KB per blob (near max)
    let payload: String = (0..blob_size).map(|_| 'D').collect();

    let running = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let accepted = Arc::new(AtomicUsize::new(0));
    let submitted = Arc::new(AtomicUsize::new(0));
    let bytes_sent = Arc::new(AtomicUsize::new(0));
    let latencies = Arc::new(Mutex::new(Vec::with_capacity(100_000)));

    // Spawn writer tasks
    let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency));
    let mut writer_handles = Vec::new();
    for worker_id in 0..concurrency {
        let c = client.clone();
        let run = running.clone();
        let acc = accepted.clone();
        let sub_count = submitted.clone();
        let bs = bytes_sent.clone();
        let lats = latencies.clone();
        let sem = semaphore.clone();
        let data = payload.clone();

        writer_handles.push(tokio::spawn(async move {
            let mut i = 0u64;
            while run.load(Ordering::Relaxed) {
                let _permit = sem.clone().acquire_owned().await.unwrap();
                let start = Instant::now();
                let sub = PlaintextBlobSub {
                    sequencer_id: format!("sustained-{worker_id}"),
                    data: format!("{}-{i}", &data[..data.len().saturating_sub(20)]),
                };
                let body_size = sub.data.len() + sub.sequencer_id.len() + 40;
                sub_count.fetch_add(1, Ordering::Relaxed);
                if let Ok(resp) = c
                    .post(format!("{}/blob", base_url()))
                    .json(&sub)
                    .send()
                    .await
                {
                    if resp.status().is_success() {
                        acc.fetch_add(1, Ordering::Relaxed);
                        bs.fetch_add(body_size, Ordering::Relaxed);
                    }
                }
                lats.lock().await.push(start.elapsed().as_secs_f64() * 1000.0);
                i += 1;
            }
        }));
    }

    // Spawn queue depth sampler
    let queue_depths = Arc::new(Mutex::new(Vec::new()));
    let qd = queue_depths.clone();
    let run2 = running.clone();
    let sample_client = client.clone();
    let sampler = tokio::spawn(async move {
        while run2.load(Ordering::Relaxed) {
            if let Ok(resp) = sample_client
                .get(format!("{}/status", base_url()))
                .send()
                .await
            {
                if let Ok(s) = resp.json::<StatusResp>().await {
                    qd.lock().await.push(s.pending_blobs);
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });

    // Run for the specified duration
    tokio::time::sleep(duration).await;
    running.store(false, Ordering::Relaxed);

    // Wait for writers to finish
    for h in writer_handles {
        let _ = h.await;
    }
    let _ = sampler.await;

    // Wait for queue to drain (one more step cycle)
    tokio::time::sleep(Duration::from_secs(5)).await;

    // Get final step count
    let status_after = fetch_status(client).await;
    let steps_after = status_after.current_step;
    let steps_produced = steps_after.saturating_sub(steps_before);

    // Verify DA chunks from produced steps
    let mut da_chunks_verified = 0usize;
    let mut da_chunks_valid = 0usize;
    for step_num in steps_before..steps_after {
        if let Ok(resp) = client
            .get(format!("{}/step/{step_num}", base_url()))
            .send()
            .await
        {
            if let Ok(sr) = resp.json::<StepResp>().await {
                let total = sr.step.da_total_chunks.unwrap_or(0);
                let chunk_root = sr.step.da_chunk_root.unwrap_or_default();
                if total == 0 || chunk_root.is_empty() {
                    continue;
                }
                // Verify up to 4 random chunks per step
                let check_count = total.min(4);
                let mut rng = rand::thread_rng();
                for _ in 0..check_count {
                    let idx = rng.gen_range(0..total);
                    if let Ok(resp) = client
                        .get(format!("{}/step/{step_num}/chunk/{idx}", base_url()))
                        .send()
                        .await
                    {
                        if let Ok(val) = resp.json::<serde_json::Value>().await {
                            let chunk_val = val.get("Ok").unwrap_or(&val);
                            if let Ok(cr) =
                                serde_json::from_value::<ChunkResp>(chunk_val.clone())
                            {
                                da_chunks_verified += 1;
                                let chunk_data =
                                    hex::decode(&cr.data_hex).unwrap_or_default();
                                let leaf_hash = sha256_hash(&chunk_data);
                                if verify_merkle_proof(
                                    &leaf_hash,
                                    &cr.merkle_proof,
                                    &cr.chunk_merkle_root,
                                ) {
                                    da_chunks_valid += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let avg_step_blobs = if steps_produced > 0 {
        accepted.load(Ordering::Relaxed) as f64 / steps_produced as f64
    } else {
        0.0
    };

    let samples = queue_depths.lock().await.clone();

    SustainedResult {
        duration_secs: duration.as_secs_f64(),
        blobs_submitted: submitted.load(Ordering::Relaxed),
        blobs_accepted: accepted.load(Ordering::Relaxed),
        bytes_sent: bytes_sent.load(Ordering::Relaxed),
        steps_before,
        steps_after,
        steps_produced,
        da_chunks_verified,
        da_chunks_valid,
        avg_step_blobs,
        queue_samples: samples,
    }
}

// ─── Phase 5: Concurrent read storm ─────────────────────────────────────────

struct ReadStormResult {
    total_reads: usize,
    step_reads: usize,
    chunk_reads: usize,
    chunk_merkle_valid: usize,
    errors: usize,
    p50_ms: f64,
    p99_ms: f64,
    wall_secs: f64,
}

async fn run_read_storm(client: &reqwest::Client, duration: Duration) -> ReadStormResult {
    // Get current step count to know what to read
    let status = fetch_status(client).await;
    let max_step = status.current_step;
    if max_step == 0 {
        return ReadStormResult {
            total_reads: 0, step_reads: 0, chunk_reads: 0,
            chunk_merkle_valid: 0, errors: 0,
            p50_ms: 0.0, p99_ms: 0.0, wall_secs: 0.0,
        };
    }

    // Mix of reads: /status (fast), /step/{n}/chunk/{i} (medium — fixed size),
    // /verify (heavy — proves chain)
    // Avoid /step/{n} because steps with many blobs produce multi-GB JSON.
    let num_workers = 500;
    let max_inflight = 1000;
    let running = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let step_reads = Arc::new(AtomicUsize::new(0)); // status + verify reads
    let chunk_reads = Arc::new(AtomicUsize::new(0));
    let merkle_valid = Arc::new(AtomicUsize::new(0));
    let errors = Arc::new(AtomicUsize::new(0));
    let latencies = Arc::new(Mutex::new(Vec::with_capacity(500_000)));
    let semaphore = Arc::new(tokio::sync::Semaphore::new(max_inflight));

    let wall_start = Instant::now();
    let mut handles = Vec::new();

    for _ in 0..num_workers {
        let c = client.clone();
        let run = running.clone();
        let sr = step_reads.clone();
        let cr = chunk_reads.clone();
        let mv = merkle_valid.clone();
        let err = errors.clone();
        let lats = latencies.clone();
        let sem = semaphore.clone();

        handles.push(tokio::spawn(async move {
            use rand::SeedableRng;
            let mut rng = rand::rngs::StdRng::from_entropy();
            while run.load(Ordering::Relaxed) {
                let _permit = match sem.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        tokio::task::yield_now().await;
                        continue;
                    }
                };
                let step = rng.gen_range(0..max_step);
                let start = Instant::now();

                // 30% status, 70% chunk reads (avoid full step reads — they can be GB-sized)
                let roll: f64 = rng.gen();
                if roll < 0.3 {
                    // Status read
                    match c.get(format!("{}/status", base_url())).send().await {
                        Ok(resp) if resp.status().is_success() => {
                            let _ = resp.bytes().await;
                            sr.fetch_add(1, Ordering::Relaxed);
                        }
                        _ => { err.fetch_add(1, Ordering::Relaxed); }
                    }
                } else {
                    // Chunk read with merkle verification
                    let chunk_idx: usize = rng.gen_range(0..16);
                    match c.get(format!("{}/step/{step}/chunk/{chunk_idx}", base_url())).send().await {
                        Ok(resp) if resp.status().is_success() => {
                            if let Ok(val) = resp.json::<serde_json::Value>().await {
                                let chunk_val = val.get("Ok").unwrap_or(&val);
                                if let Ok(chunk) = serde_json::from_value::<ChunkResp>(chunk_val.clone()) {
                                    cr.fetch_add(1, Ordering::Relaxed);
                                    let data = hex::decode(&chunk.data_hex).unwrap_or_default();
                                    let leaf = sha256_hash(&data);
                                    if verify_merkle_proof(&leaf, &chunk.merkle_proof, &chunk.chunk_merkle_root) {
                                        mv.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                        }
                        _ => { err.fetch_add(1, Ordering::Relaxed); }
                    }
                }
                lats.lock().await.push(start.elapsed().as_secs_f64() * 1000.0);
            }
        }));
    }

    tokio::time::sleep(duration).await;
    running.store(false, Ordering::Relaxed);
    for h in handles {
        let _ = h.await;
    }
    let wall_secs = wall_start.elapsed().as_secs_f64();

    let mut lats = latencies.lock().await;
    lats.sort_by(|a, b| a.partial_cmp(b).unwrap());

    ReadStormResult {
        total_reads: step_reads.load(Ordering::Relaxed) + chunk_reads.load(Ordering::Relaxed),
        step_reads: step_reads.load(Ordering::Relaxed),
        chunk_reads: chunk_reads.load(Ordering::Relaxed),
        chunk_merkle_valid: merkle_valid.load(Ordering::Relaxed),
        errors: errors.load(Ordering::Relaxed),
        p50_ms: percentile(&lats, 50),
        p99_ms: percentile(&lats, 99),
        wall_secs,
    }
}

fn percentile(sorted: &[f64], pct: usize) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (pct * sorted.len() / 100).min(sorted.len() - 1);
    sorted[idx]
}

// ─── Report ─────────────────────────────────────────────────────────────────

fn print_report(
    bidders: &[BidderState],
    cutoff_step: usize,
    attacks: &[AttackResult],
    stress: &[StressResult],
    sustained: Option<&SustainedResult>,
    read_storm: Option<&ReadStormResult>,
    chain_valid: bool,
    steps_verified: usize,
    proof_bytes: usize,
    vk_bytes: usize,
) {
    let line = "═".repeat(70);
    let thin = "─".repeat(70);
    println!("\n{BOLD}{line}{RST}");
    println!("{BOLD}  VDF TIMESTAMPER — ADVERSARIAL SIMULATION REPORT{RST}");
    println!("{BOLD}{line}{RST}\n");

    // ── Auction results ──
    println!("{BOLD}SEALED-BID AUCTION{RST}");
    println!("  Bidders: {NUM_BIDDERS}");
    println!("  Cutoff step: {cutoff_step}");

    // Winner: highest bid in earliest step
    let winner = bidders
        .iter()
        .filter(|b| b.submitted_step.is_some())
        .min_by_key(|b| {
            (
                b.submitted_step.unwrap(),
                std::cmp::Reverse(b.bid_amount),
            )
        });
    if let Some(w) = winner {
        println!(
            "  {GREEN}Winner: bidder-{} with ${} (step {}, verified: {}){RST}",
            w.bidder_id,
            w.bid_amount,
            w.submitted_step.unwrap(),
            w.reveal_verified
        );
    }

    let reveals_ok = bidders.iter().filter(|b| b.reveal_verified).count();
    let submitted = bidders.iter().filter(|b| b.blob_hash.is_some()).count();
    println!("  Bids submitted: {submitted}/{NUM_BIDDERS}");
    println!("  Reveals verified: {reveals_ok}/{NUM_BIDDERS}");

    // ── Attack results ──
    println!("\n{BOLD}ADVERSARIAL RESULTS{RST}");
    println!("  {:<22} {:<12} {}", "Attack", "Result", "Detail");
    println!("  {thin}");

    for attack in attacks {
        let (name, defeated, detail) = match attack {
            AttackResult::FrontRunner {
                info_leaked,
                detail,
                ..
            } => ("Front-running", !info_leaked, detail.as_str()),
            AttackResult::DoSFlooder {
                rejected_429,
                accepted: dos_accepted,
                total_sent,
                detail,
            } => {
                // DEFEATED if rate limit blocks some requests.
                // If rate limit is disabled (all accepted, 0 rejected), report N/A —
                // this is a configurable infra defense, not a protocol vulnerability.
                let defeated = if *rejected_429 > 0 {
                    true
                } else if *dos_accepted == *total_sent {
                    // Rate limit disabled — skip; will print custom label below
                    false
                } else {
                    false
                };
                let is_na = *rejected_429 == 0 && *dos_accepted == *total_sent;
                if is_na {
                    let result_str = format!("{YELLOW}N/A{RST}     ");
                    println!("  {:<22} {:<21} {}", "DoS flooding", result_str, detail);
                    continue;
                }
                ("DoS flooding", defeated, detail.as_str())
            }
            AttackResult::LateBidder {
                provably_late,
                detail,
                ..
            } => ("Late submission", *provably_late, detail.as_str()),
            AttackResult::Equivocation {
                mismatches,
                detail,
                ..
            } => ("Equivocation", *mismatches == 0, detail.as_str()),
            AttackResult::DAVerifier {
                merkle_invalid,
                detail,
                ..
            } => ("DA verification", *merkle_invalid == 0, detail.as_str()),
        };
        let result_str = if defeated {
            format!("{GREEN}DEFEATED{RST}")
        } else {
            format!("{RED}EXPLOITED{RST}")
        };
        println!("  {:<22} {:<21} {}", name, result_str, detail);
    }

    // ── Stress test ──
    println!("\n{BOLD}THROUGHPUT STRESS TEST{RST}  (32 KB blobs, 5000 requests/level)");
    println!(
        "  {:>8} {:>8} {:>8} {:>8} {:>10} {:>9} {:>9} {:>9}",
        "Conc", "p50ms", "p95ms", "p99ms", "Accepted", "Wall(s)", "req/s", "MB/s"
    );
    println!("  {thin}");

    for s in stress {
        println!(
            "  {:>8} {:>8.1} {:>8.1} {:>8.1} {:>6}/{:<4} {:>8.1} {:>9.0} {:>8.1}",
            s.concurrency, s.p50_ms, s.p95_ms, s.p99_ms,
            s.accepted, s.total_requests,
            s.wall_secs, s.rps, s.mbps,
        );
    }

    let total_accepted: usize = stress.iter().map(|s| s.accepted).sum();
    let total_bytes: usize = stress.iter().map(|s| s.bytes_sent).sum();
    let total_wall: f64 = stress.iter().map(|s| s.wall_secs).sum();
    println!(
        "\n  {DIM}Total: {total_accepted} accepted, {:.1} MB sent, {:.1}s wall, ~{:.0} avg req/s{RST}",
        total_bytes as f64 / 1024.0 / 1024.0,
        total_wall,
        if total_wall > 0.0 { total_accepted as f64 / total_wall } else { 0.0 },
    );

    // ── Sustained load ──
    if let Some(s) = sustained {
        println!("\n{BOLD}SUSTAINED LOAD TEST{RST}  (100 concurrent writers, 48 KB blobs, {:.0}s)", s.duration_secs);
        println!("  Blobs submitted:   {}", s.blobs_submitted);
        println!("  Blobs accepted:    {} ({:.1}%)", s.blobs_accepted,
            if s.blobs_submitted > 0 { s.blobs_accepted as f64 / s.blobs_submitted as f64 * 100.0 } else { 0.0 });
        println!("  Data sent:         {:.1} MB", s.bytes_sent as f64 / 1024.0 / 1024.0);
        println!("  Throughput:        {:.0} req/s, {:.1} MB/s",
            if s.duration_secs > 0.0 { s.blobs_accepted as f64 / s.duration_secs } else { 0.0 },
            if s.duration_secs > 0.0 { s.bytes_sent as f64 / s.duration_secs / 1024.0 / 1024.0 } else { 0.0 },
        );
        println!("  VDF steps produced: {} (step {}→{})", s.steps_produced, s.steps_before, s.steps_after);
        println!("  Avg blobs/step:    {:.0}", s.avg_step_blobs);
        if !s.queue_samples.is_empty() {
            let avg_q: f64 = s.queue_samples.iter().sum::<usize>() as f64 / s.queue_samples.len() as f64;
            let max_q = s.queue_samples.iter().max().unwrap_or(&0);
            println!("  Queue depth:       avg={:.0}, peak={}", avg_q, max_q);
        }
        println!("  DA verified:       {}/{} chunks valid", s.da_chunks_valid, s.da_chunks_verified);
    }

    // ── Read storm ──
    if let Some(r) = read_storm {
        println!("\n{BOLD}READ STORM{RST}  (1000 concurrent readers, {:.0}s)", r.wall_secs);
        println!("  Total reads:       {} ({} status + {} chunk+verify)", r.total_reads, r.step_reads, r.chunk_reads);
        println!("  Read throughput:   {:.0} reads/s",
            if r.wall_secs > 0.0 { r.total_reads as f64 / r.wall_secs } else { 0.0 });
        println!("  Latency:           p50={:.1}ms, p99={:.1}ms", r.p50_ms, r.p99_ms);
        println!("  Merkle verified:   {}/{} chunks valid", r.chunk_merkle_valid, r.chunk_reads);
        if r.errors > 0 {
            println!("  Errors:            {}", r.errors);
        }
    }

    // ── Proof integrity ──
    println!("\n{BOLD}PROOF INTEGRITY{RST}");
    if chain_valid {
        println!("  Nova IVC chain: {GREEN}VALID{RST} ({steps_verified} steps)");
    } else {
        println!("  Nova IVC chain: {RED}INVALID{RST}");
    }
    if proof_bytes > 0 {
        println!(
            "  Compressed proof: {:.1} KB (constant-size)",
            proof_bytes as f64 / 1024.0
        );
        println!(
            "  Verifier key: {:.1} MB (constant-size)",
            vk_bytes as f64 / 1024.0 / 1024.0
        );
    } else {
        println!("  {DIM}(proof export skipped — no steps){RST}");
    }

    println!(
        "\n{DIM}  Note: KZG trusted setup uses insecure seed (dev mode).{RST}"
    );
    println!("{BOLD}{line}{RST}\n");
}

// ─── Main orchestrator ──────────────────────────────────────────────────────

/// Restart remote server via SSH with given env vars.
/// Runs: killall vdf-timestamper; rm -rf REMOTE_DATA_DIR;
/// RATE_LIMIT=X STEP_INTERVAL=Y ./vdf-timestamper --data-path REMOTE_DATA_DIR
fn restart_remote_server(ssh_host: &str, rate_limit: usize, step_interval: u64) {
    // Two separate SSH commands:
    // 1. Kill + clean (blocking)
    let kill_cmd = format!(
        "killall -9 vdf-timestamper 2>/dev/null; sleep 1; \
         cd ~/vdf-timestamper && rm -rf {REMOTE_DATA_DIR}"
    );
    let _ = Command::new("ssh")
        .arg(ssh_host)
        .arg(&kill_cmd)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    // 2. Start server in background.
    // Use ssh -f -n to fork SSH to background after starting the remote command.
    let start_cmd = format!(
        "cd ~/vdf-timestamper && ulimit -n 65535 && \
         RATE_LIMIT={rate_limit} STEP_INTERVAL={step_interval} \
         nohup ./vdf-timestamper --data-path {REMOTE_DATA_DIR} > /tmp/vdf-server.log 2>&1 &"
    );
    let status = Command::new("ssh")
        .arg("-f")          // fork to background — ssh parent exits immediately
        .arg("-n")          // redirect stdin from /dev/null
        .arg(ssh_host)
        .arg(&start_cmd)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("Failed to ssh");
    if !status.success() {
        panic!("SSH start command failed with {status}");
    }
}

static SSH_HOST: OnceLock<String> = OnceLock::new();

fn ssh_host() -> Option<&'static str> {
    SSH_HOST.get().map(|s| s.as_str())
}

#[tokio::main]
async fn main() {
    // Parse optional --url and --ssh arguments
    let args: Vec<String> = std::env::args().collect();
    let remote_mode = args.iter().any(|a| a == "--url" || a.starts_with("--url="));
    if let Some(pos) = args.iter().position(|a| a == "--url") {
        if let Some(url) = args.get(pos + 1) {
            BASE_URL.set(url.trim_end_matches('/').to_string()).ok();
        }
    } else if let Some(arg) = args.iter().find(|a| a.starts_with("--url=")) {
        let url = arg.strip_prefix("--url=").unwrap();
        BASE_URL.set(url.trim_end_matches('/').to_string()).ok();
    }

    // --ssh user@host: enables remote server management between phases
    if let Some(pos) = args.iter().position(|a| a == "--ssh") {
        if let Some(host) = args.get(pos + 1) {
            SSH_HOST.set(host.to_string()).ok();
        }
    } else if let Some(arg) = args.iter().find(|a| a.starts_with("--ssh=")) {
        let host = arg.strip_prefix("--ssh=").unwrap();
        SSH_HOST.set(host.to_string()).ok();
    }

    let sim_start = Instant::now();

    println!("\n{BOLD}{}{RST}", "=".repeat(70));
    println!(
        "{BOLD}  VDF Timestamper — Adversarial Auction Simulation{RST}"
    );
    println!("{BOLD}{}{RST}\n", "=".repeat(70));

    if remote_mode {
        println!("  {CYAN}Target:{RST} {}", base_url());
    }

    // ═══════════════════════════════════════════════════════════════
    // PHASE 1+2: Auction with adversarial agents
    // ═══════════════════════════════════════════════════════════════

    let mut server: Option<Child> = None;
    if remote_mode {
        println!("{BOLD}[Phase 1] Sealed-Bid Auction + Adversarial Agents{RST}");
        if let Some(host) = ssh_host() {
            println!("  {CYAN}...{RST} Starting remote server via SSH (RATE_LIMIT=150, STEP_INTERVAL=5)");
            restart_remote_server(host, 150, 5);
            tokio::time::sleep(Duration::from_secs(6)).await;
        } else {
            println!("  {CYAN}...{RST} Connecting to remote server at {}", base_url());
        }
        wait_for_ready(Duration::from_secs(15)).await;
        println!("  {GREEN}OK{RST}  Server reachable");
    } else {
        println!("{BOLD}[Phase 1] Sealed-Bid Auction + Adversarial Agents{RST}");
        println!("  {CYAN}...{RST} Starting server (STEP_INTERVAL=5s, RATE_LIMIT=150)");
        server = Some(start_server(150, 5));
        wait_for_ready(Duration::from_secs(30)).await;
        println!("  {GREEN}OK{RST}  Server ready");
    }

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(200)
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();

    let (tx, mut rx) = mpsc::channel::<AttackResult>(16);

    // Run auction FIRST — submit all 50 bids before starting disruptive agents
    println!("  {CYAN}...{RST} Submitting {NUM_BIDDERS} encrypted bids...");
    let bidders = run_auction(&client).await;

    // Determine cutoff step (the last step that contains honest bids)
    let cutoff_step = bidders
        .iter()
        .filter_map(|b| b.submitted_step)
        .max()
        .unwrap_or(0);

    // Now start ALL adversarial agents (bids are safely committed)
    println!("  {CYAN}...{RST} Launching 5 adversarial agents...");

    let fr_client = client.clone();
    let fr_tx = tx.clone();
    let fr_handle = tokio::spawn(async move { front_runner(fr_client, fr_tx).await });

    let dos_client = client.clone();
    let dos_tx = tx.clone();
    let dos_handle = tokio::spawn(async move { dos_flooder(dos_client, dos_tx).await });

    let eq_client = client.clone();
    let eq_tx = tx.clone();
    let eq_handle = tokio::spawn(async move { equivocation_checker(eq_client, eq_tx).await });

    let da_client = client.clone();
    let da_tx = tx.clone();
    let da_handle = tokio::spawn(async move { da_verifier(da_client, da_tx).await });

    let late_client = client.clone();
    let late_tx = tx.clone();
    let late_handle = tokio::spawn(async move {
        late_bidder(late_client, cutoff_step, late_tx).await;
    });
    drop(tx);

    // Wait for all agents
    println!("  {CYAN}...{RST} Waiting for adversarial agents to finish...");
    let _ = fr_handle.await;
    let _ = dos_handle.await;
    let _ = eq_handle.await;
    let _ = da_handle.await;
    let _ = late_handle.await;

    let mut attacks = Vec::new();
    while let Some(result) = rx.recv().await {
        attacks.push(result);
    }

    // Verify proof chain
    println!("  {CYAN}...{RST} Verifying proof chain...");
    let verify: VerifyResp = {
        let mut v = None;
        for _ in 0..5 {
            if let Ok(resp) = client.get(format!("{}/verify", base_url())).send().await {
                if let Ok(vr) = resp.json::<VerifyResp>().await {
                    v = Some(vr);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        v.unwrap_or(VerifyResp { valid: false, steps_verified: 0 })
    };

    // Export compressed proof
    println!("  {CYAN}...{RST} Exporting compressed proof...");
    let (proof_bytes, vk_bytes) = match client
        .get(format!("{}/proof/export", base_url()))
        .send()
        .await
    {
        Ok(resp) => {
            // The response is Result<ProofExport, String> - try parsing as the Ok variant
            if let Ok(export) = resp.json::<serde_json::Value>().await {
                if let Some(ok) = export.get("Ok") {
                    let pb = ok
                        .get("proof_size_bytes")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0) as usize;
                    let vb = ok
                        .get("vk_size_bytes")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0) as usize;
                    (pb, vb)
                } else {
                    (0, 0)
                }
            } else {
                (0, 0)
            }
        }
        Err(_) => (0, 0),
    };

    // ── Read storm on Phase 1 server (small steps, fast reads) ──
    println!("\n{BOLD}[Phase 1b] Read Storm{RST}  (while step data is small)");

    let read_client = reqwest::Client::builder()
        .pool_max_idle_per_host(2000)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    println!("  {CYAN}...{RST} 500 concurrent readers, 30 seconds");
    let read_storm = run_read_storm(&read_client, Duration::from_secs(30)).await;
    println!(
        "  {GREEN}OK{RST}  {} reads ({:.0}/s), p50={:.1}ms, p99={:.1}ms",
        read_storm.total_reads,
        if read_storm.wall_secs > 0.0 { read_storm.total_reads as f64 / read_storm.wall_secs } else { 0.0 },
        read_storm.p50_ms,
        read_storm.p99_ms,
    );

    println!("  {GREEN}OK{RST}  Phase 1 complete");

    if !remote_mode {
        if let Some(s) = server.take() {
            kill_server(s);
        }
        std::thread::sleep(Duration::from_secs(1));
    }

    // ═══════════════════════════════════════════════════════════════
    // PHASE 3: Throughput stress test
    // ═══════════════════════════════════════════════════════════════
    println!("\n{BOLD}[Phase 2] Throughput Stress Test{RST}");

    if remote_mode {
        if let Some(host) = ssh_host() {
            println!("  {CYAN}...{RST} Restarting remote server (RATE_LIMIT=1000000, STEP_INTERVAL=3)");
            restart_remote_server(host, 1_000_000, 3);
            tokio::time::sleep(Duration::from_secs(6)).await;
            wait_for_ready(Duration::from_secs(15)).await;
            println!("  {GREEN}OK{RST}  Server restarted (rate limit disabled)");
        } else {
            println!("  {CYAN}...{RST} Using remote server (ensure RATE_LIMIT is high on server)");
        }
    } else {
        println!(
            "  {CYAN}...{RST} Starting server (STEP_INTERVAL=3s, RATE_LIMIT=1000000)"
        );
        server = Some(start_server(1_000_000, 3));
        wait_for_ready(Duration::from_secs(30)).await;
        println!("  {GREEN}OK{RST}  Server ready (rate limit disabled)");
    }

    let stress_client = reqwest::Client::builder()
        .pool_max_idle_per_host(1200)
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();

    let stress = run_stress_test(&stress_client).await;

    println!("  {GREEN}OK{RST}  Stress test complete");

    // ═══════════════════════════════════════════════════════════════
    // PHASE 4: Sustained load test (reuses running server)
    // ═══════════════════════════════════════════════════════════════
    println!("\n{BOLD}[Phase 3] Sustained Write Load{RST}");
    println!("  {CYAN}...{RST} 100 concurrent writers, 48 KB blobs, 60 seconds");

    // Wait a beat for previous stress test queue to drain
    tokio::time::sleep(Duration::from_secs(5)).await;

    let sustained = run_sustained_load(&stress_client, Duration::from_secs(60)).await;
    println!(
        "  {GREEN}OK{RST}  {:.1} MB sent, {} steps produced, {}/{} DA chunks verified",
        sustained.bytes_sent as f64 / 1024.0 / 1024.0,
        sustained.steps_produced,
        sustained.da_chunks_valid,
        sustained.da_chunks_verified,
    );

    if let Some(s) = server.take() {
        kill_server(s);
    }

    // ═══════════════════════════════════════════════════════════════
    // REPORT
    // ═══════════════════════════════════════════════════════════════
    let elapsed = sim_start.elapsed();
    print_report(
        &bidders,
        cutoff_step,
        &attacks,
        &stress,
        Some(&sustained),
        Some(&read_storm),
        verify.valid,
        verify.steps_verified,
        proof_bytes,
        vk_bytes,
    );

    println!(
        "{DIM}  Total simulation time: {:.1}s{RST}\n",
        elapsed.as_secs_f64()
    );

    // Cleanup (local mode only)
    if !remote_mode {
        let _ = std::fs::remove_dir_all(local_data_dir());
    }
}
