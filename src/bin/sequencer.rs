use clap::Parser;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::time::Duration;

#[derive(Parser)]
#[command(about = "Demo sequencer — sends random text blobs to the timestamping server")]
struct Args {
    #[arg(short, long, default_value = "seq-1")]
    id: String,

    #[arg(short, long, default_value = "http://localhost:3333")]
    server: String,

    /// Seconds between submissions
    #[arg(short = 't', long, default_value = "2")]
    interval: u64,

    /// Number of blobs (0 = infinite)
    #[arg(short, long, default_value = "10")]
    count: u64,

    /// Encrypt blobs before submission (censorship resistance)
    #[arg(short, long, default_value = "true")]
    encrypt: bool,

    /// Use timelock encryption (auto-reveal via drand beacon)
    #[arg(long)]
    timelock: bool,

    /// Timelock delay in seconds (default 30 = ~10 drand rounds ahead)
    #[arg(long, default_value = "30")]
    timelock_delay: u64,
}

#[derive(Serialize)]
struct PlaintextSub {
    sequencer_id: String,
    data: String,
}

#[derive(Serialize)]
struct EncryptedSub {
    sequencer_id: String,
    ciphertext_hex: String,
    nonce_hex: String,
    commitment_hex: String,
}

#[derive(Serialize)]
struct TimelockSub {
    sequencer_id: String,
    ciphertext_hex: String,
    nonce_hex: String,
    commitment_hex: String,
    tlock_ciphertext_hex: String,
    tlock_round: u64,
}

#[derive(Serialize)]
struct KeyRecord {
    blob_index: u64,
    blob_hash: String,
    key_hex: String,
    nonce_hex: String,
    plaintext: String,
}

#[derive(Deserialize)]
struct Resp {
    blob_hash: String,
    queue_position: usize,
}

#[derive(Deserialize)]
struct DrandInfo {
    public_key: String,
    period: u64,
    genesis_time: u64,
}

#[derive(Deserialize)]
struct DrandBeacon {
    round: u64,
}

fn sha256_hash(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn generate_key() -> [u8; 32] {
    use rand::RngCore;
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    key
}

fn encrypt_aes(key: &[u8; 32], plaintext: &[u8]) -> (Vec<u8>, [u8; 12]) {
    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes256Gcm, Nonce,
    };
    use rand::RngCore;
    let cipher = Aes256Gcm::new(key.into());
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher.encrypt(nonce, plaintext).expect("encryption failed");
    (ciphertext, nonce_bytes)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let client = reqwest::Client::new();
    let mode = if args.timelock {
        "timelock"
    } else if args.encrypt {
        "encrypted"
    } else {
        "plaintext"
    };
    println!("Sequencer '{}' → {} ({})", args.id, args.server, mode);

    // For timelock mode, fetch drand chain info
    let drand_info = if args.timelock {
        let chain_hash = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971";
        let url = format!("https://api.drand.sh/{chain_hash}/info");
        let info: DrandInfo = client.get(&url).send().await?.json().await?;
        println!(
            "  Drand quicknet: period={}s, genesis={}",
            info.period, info.genesis_time
        );
        println!("  Timelock delay: {}s (~{} rounds ahead)", args.timelock_delay, args.timelock_delay / info.period);
        Some(info)
    } else {
        None
    };

    // Open key file for encrypted mode (not needed for timelock — auto-decrypted)
    let key_file_path = format!("keys_{}.jsonl", args.id);
    let mut key_file = if args.encrypt && !args.timelock {
        Some(
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&key_file_path)?,
        )
    } else {
        None
    };

    if args.encrypt && !args.timelock {
        println!("Keys saved to: {key_file_path}");
    }

    let mut i = 0u64;
    loop {
        if args.count > 0 && i >= args.count {
            break;
        }

        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis();
        let data = format!("{}-{}-{}", args.id, i, ts);

        if args.timelock {
            let info = drand_info.as_ref().unwrap();
            let pk = hex::decode(&info.public_key)?;

            // Calculate target round: current time + delay
            let now_secs = (ts / 1000) as u64;
            let target_round = if now_secs > info.genesis_time {
                (now_secs + args.timelock_delay - info.genesis_time) / info.period + 1
            } else {
                1
            };

            // Generate random 16-byte file key
            let mut file_key = [0u8; 16];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut file_key);

            // tlock-encrypt the file key
            let mut tlock_ct = Vec::new();
            tlock::encrypt(&mut tlock_ct, &file_key[..], &pk, target_round)?;

            // AES-GCM encrypt the data with SHA256(file_key)
            let aes_key: [u8; 32] = Sha256::digest(&file_key).into();
            let (aes_ct, nonce) = encrypt_aes(&aes_key, data.as_bytes());
            let commitment = hex::encode(sha256_hash(data.as_bytes()));

            match client
                .post(format!("{}/blob/timelock", args.server))
                .json(&TimelockSub {
                    sequencer_id: args.id.clone(),
                    ciphertext_hex: hex::encode(&aes_ct),
                    nonce_hex: hex::encode(nonce),
                    commitment_hex: commitment,
                    tlock_ciphertext_hex: hex::encode(&tlock_ct),
                    tlock_round: target_round,
                })
                .send()
                .await
            {
                Ok(resp) => {
                    if let Ok(r) = resp.json::<Resp>().await {
                        println!(
                            "[{}] #{i}: hash={}... pos={} (timelock round={target_round})",
                            args.id,
                            &r.blob_hash[..12],
                            r.queue_position
                        );
                    }
                }
                Err(e) => eprintln!("[{}] error: {e}", args.id),
            }
        } else if args.encrypt {
            let key = generate_key();
            let (ciphertext, nonce) = encrypt_aes(&key, data.as_bytes());
            let commitment = hex::encode(sha256_hash(data.as_bytes()));

            match client
                .post(format!("{}/blob/encrypted", args.server))
                .json(&EncryptedSub {
                    sequencer_id: args.id.clone(),
                    ciphertext_hex: hex::encode(&ciphertext),
                    nonce_hex: hex::encode(nonce),
                    commitment_hex: commitment,
                })
                .send()
                .await
            {
                Ok(resp) => {
                    if let Ok(r) = resp.json::<Resp>().await {
                        println!(
                            "[{}] #{i}: hash={}... pos={} (encrypted)",
                            args.id,
                            &r.blob_hash[..12],
                            r.queue_position
                        );
                        // Save key for later reveal
                        if let Some(f) = key_file.as_mut() {
                            let record = KeyRecord {
                                blob_index: i,
                                blob_hash: r.blob_hash,
                                key_hex: hex::encode(key),
                                nonce_hex: hex::encode(nonce),
                                plaintext: data.clone(),
                            };
                            let line = serde_json::to_string(&record)?;
                            writeln!(f, "{line}")?;
                        }
                    }
                }
                Err(e) => eprintln!("[{}] error: {e}", args.id),
            }
        } else {
            match client
                .post(format!("{}/blob", args.server))
                .json(&PlaintextSub {
                    sequencer_id: args.id.clone(),
                    data: data.clone(),
                })
                .send()
                .await
            {
                Ok(resp) => {
                    if let Ok(r) = resp.json::<Resp>().await {
                        println!(
                            "[{}] #{i}: hash={}... pos={}",
                            args.id,
                            &r.blob_hash[..12],
                            r.queue_position
                        );
                    }
                }
                Err(e) => eprintln!("[{}] error: {e}", args.id),
            }
        }

        i += 1;
        tokio::time::sleep(Duration::from_secs(args.interval)).await;
    }

    println!("Sequencer '{}' done — sent {i} blobs ({mode}).", args.id);
    Ok(())
}
