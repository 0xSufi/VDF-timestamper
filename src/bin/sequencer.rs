use clap::Parser;
use serde::{Deserialize, Serialize};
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

fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn generate_key() -> [u8; 32] {
    use rand::RngCore;
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    key
}

fn encrypt(key: &[u8; 32], plaintext: &[u8]) -> (Vec<u8>, [u8; 12]) {
    use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm, Nonce};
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
    let mode = if args.encrypt { "encrypted" } else { "plaintext" };
    println!("Sequencer '{}' → {} ({})", args.id, args.server, mode);

    // Open key file for encrypted mode
    let key_file_path = format!("keys_{}.jsonl", args.id);
    let mut key_file = if args.encrypt {
        Some(
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&key_file_path)?,
        )
    } else {
        None
    };

    if args.encrypt {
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

        if args.encrypt {
            let key = generate_key();
            let (ciphertext, nonce) = encrypt(&key, data.as_bytes());
            let commitment = hex::encode(sha256(data.as_bytes()));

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
