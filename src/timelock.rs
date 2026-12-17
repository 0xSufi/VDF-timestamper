use serde::Deserialize;
use sha2::{Digest, Sha256};
use tracing::{error, info, warn};

/// Drand quicknet chain hash.
const DRAND_CHAIN_HASH: &str =
    "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971";
const DRAND_API: &str = "https://api.drand.sh";

#[derive(Debug, Deserialize)]
pub struct DrandChainInfo {
    pub public_key: String,
    pub period: u64,
    pub genesis_time: u64,
    pub hash: String,
}

#[derive(Debug, Deserialize)]
pub struct DrandBeacon {
    pub round: u64,
    pub signature: String,
}

/// Client for the drand randomness beacon network.
pub struct DrandClient {
    public_key: Vec<u8>,
    period: u64,
    genesis_time: u64,
    http: reqwest::Client,
}

impl DrandClient {
    /// Connect to drand quicknet and fetch chain info.
    pub async fn connect() -> Result<Self, String> {
        let http = reqwest::Client::new();
        let url = format!("{DRAND_API}/{DRAND_CHAIN_HASH}/info");
        let info: DrandChainInfo = http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("drand connect: {e}"))?
            .json()
            .await
            .map_err(|e| format!("drand info parse: {e}"))?;
        let public_key =
            hex::decode(&info.public_key).map_err(|e| format!("decode drand pk: {e}"))?;
        info!(
            period = info.period,
            genesis = info.genesis_time,
            pk_len = public_key.len(),
            "Connected to drand quicknet"
        );
        Ok(DrandClient {
            public_key,
            period: info.period,
            genesis_time: info.genesis_time,
            http,
        })
    }

    /// Fetch beacon for a specific round. Blocks until the round is available.
    pub async fn get_beacon(&self, round: u64) -> Result<DrandBeacon, String> {
        let url = format!("{DRAND_API}/{DRAND_CHAIN_HASH}/public/{round}");
        self.http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("drand fetch round {round}: {e}"))?
            .json()
            .await
            .map_err(|e| format!("drand parse round {round}: {e}"))
    }

    /// Get the latest available round.
    pub async fn latest_round(&self) -> Result<u64, String> {
        let url = format!("{DRAND_API}/{DRAND_CHAIN_HASH}/public/latest");
        let beacon: DrandBeacon = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("drand latest: {e}"))?
            .json()
            .await
            .map_err(|e| format!("drand latest parse: {e}"))?;
        Ok(beacon.round)
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Estimate which round will be active at a given timestamp.
    pub fn round_at(&self, timestamp: u64) -> u64 {
        if timestamp <= self.genesis_time {
            return 1;
        }
        (timestamp - self.genesis_time) / self.period + 1
    }

    /// Estimate timestamp when a given round will be available.
    pub fn round_time(&self, round: u64) -> u64 {
        self.genesis_time + (round - 1) * self.period
    }
}

/// Output of hybrid tlock + AES-GCM encryption.
pub struct TimelockEncrypted {
    /// tlock-encrypted file key (IBE ciphertext).
    pub tlock_ciphertext: Vec<u8>,
    /// AES-GCM encrypted data.
    pub aes_ciphertext: Vec<u8>,
    /// AES-GCM nonce.
    pub nonce: [u8; 12],
    /// SHA256(plaintext) commitment.
    pub commitment: [u8; 32],
}

/// Encrypt data with hybrid tlock + AES-GCM.
///
/// 1. Generate random 16-byte file key
/// 2. tlock-encrypt the file key to target drand round
/// 3. Derive 32-byte AES key via SHA256(file_key)
/// 4. AES-GCM encrypt the actual data
pub fn timelock_encrypt(
    data: &[u8],
    public_key: &[u8],
    target_round: u64,
) -> Result<TimelockEncrypted, String> {
    // Generate random 16-byte file key
    let mut file_key = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut file_key);

    // tlock-encrypt the file key
    let mut tlock_ct = Vec::new();
    tlock::encrypt(&mut tlock_ct, &file_key[..], public_key, target_round)
        .map_err(|e| format!("tlock encrypt: {e}"))?;

    // Derive 32-byte AES key from the 16-byte file key
    let aes_key: [u8; 32] = Sha256::digest(&file_key).into();

    // AES-GCM encrypt the actual data
    let (aes_ct, nonce) = crate::crypto::encrypt(&aes_key, data);

    // Commitment = SHA256(plaintext)
    let commitment = crate::merkle::sha256(data);

    Ok(TimelockEncrypted {
        tlock_ciphertext: tlock_ct,
        aes_ciphertext: aes_ct,
        nonce,
        commitment,
    })
}

/// Decrypt a timelock-encrypted blob using the drand beacon signature.
pub fn timelock_decrypt(
    tlock_ciphertext: &[u8],
    aes_ciphertext: &[u8],
    nonce: &[u8; 12],
    signature: &[u8],
) -> Result<Vec<u8>, String> {
    // tlock-decrypt to recover the file key
    let mut file_key = Vec::new();
    tlock::decrypt(&mut file_key, tlock_ciphertext, signature)
        .map_err(|e| format!("tlock decrypt: {e}"))?;

    // tlock strips trailing zero bytes from its output, so restore the 16-byte length.
    // Otherwise about 1 in 256 random file keys would give the wrong AES key.
    if file_key.len() < 16 {
        file_key.resize(16, 0);
    }

    // Derive AES key
    let aes_key: [u8; 32] = Sha256::digest(&file_key).into();

    // AES-GCM decrypt
    crate::crypto::decrypt(&aes_key, nonce, aes_ciphertext)
}

/// Background task: poll drand and auto-decrypt tlock blobs when their rounds arrive.
pub async fn auto_decrypt_loop(state: std::sync::Arc<crate::api::AppState>) {
    let drand = match DrandClient::connect().await {
        Ok(d) => d,
        Err(e) => {
            error!(error = %e, "Failed to connect to drand — timelock auto-decrypt disabled");
            return;
        }
    };

    let mut last_checked_round: u64 = 0;

    loop {
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;

        // Find the earliest pending tlock round across all step records
        let pending_round = {
            let recs = state.step_records.lock().await;
            let mut earliest: Option<u64> = None;
            for rec in recs.iter() {
                for blob in &rec.blobs {
                    if let Some(round) = blob.tlock_round {
                        // Only if not yet decrypted
                        if blob.tlock_decrypted != Some(true) {
                            earliest = Some(match earliest {
                                Some(e) => e.min(round),
                                None => round,
                            });
                        }
                    }
                }
            }
            earliest
        };

        let Some(target_round) = pending_round else {
            continue;
        };

        if target_round <= last_checked_round {
            // Already tried this round, wait a bit more
            continue;
        }

        // Check if this round is available yet
        let latest = match drand.latest_round().await {
            Ok(r) => r,
            Err(e) => {
                warn!(error = %e, "Failed to check drand latest round");
                continue;
            }
        };

        if latest < target_round {
            // Round not yet available
            continue;
        }

        // Fetch the beacon signature
        let beacon = match drand.get_beacon(target_round).await {
            Ok(b) => b,
            Err(e) => {
                warn!(round = target_round, error = %e, "Failed to fetch drand beacon");
                continue;
            }
        };

        let signature = match hex::decode(&beacon.signature) {
            Ok(s) => s,
            Err(e) => {
                error!(round = target_round, error = %e, "Failed to decode beacon signature");
                last_checked_round = target_round;
                continue;
            }
        };

        info!(round = target_round, "Drand round available, auto-decrypting tlock blobs");

        // Decrypt all blobs for this round
        let mut recs = state.step_records.lock().await;
        for rec in recs.iter_mut() {
            for (blob_idx, blob) in rec.blobs.iter_mut().enumerate() {
                if blob.tlock_round != Some(target_round) {
                    continue;
                }
                if blob.tlock_decrypted == Some(true) {
                    continue;
                }

                let tlock_ct = match blob
                    .tlock_ciphertext_hex
                    .as_deref()
                    .and_then(|h| hex::decode(h).ok())
                {
                    Some(ct) => ct,
                    None => {
                        error!(
                            step = rec.step_number,
                            blob = blob_idx,
                            "Missing tlock ciphertext"
                        );
                        continue;
                    }
                };

                let aes_ct = match hex::decode(&blob.data) {
                    Ok(ct) => ct,
                    Err(e) => {
                        error!(step = rec.step_number, blob = blob_idx, error = %e, "Failed to decode AES ciphertext");
                        continue;
                    }
                };

                let nonce: [u8; 12] = match blob
                    .nonce_hex
                    .as_deref()
                    .and_then(|n| hex::decode(n).ok())
                    .and_then(|n| n.try_into().ok())
                {
                    Some(n) => n,
                    None => {
                        error!(
                            step = rec.step_number,
                            blob = blob_idx,
                            "Missing or invalid nonce"
                        );
                        continue;
                    }
                };

                match timelock_decrypt(&tlock_ct, &aes_ct, &nonce, &signature) {
                    Ok(plaintext) => {
                        // Verify commitment
                        let computed = hex::encode(crate::merkle::sha256(&plaintext));
                        let commitment_ok = blob
                            .commitment_hex
                            .as_deref()
                            .map(|c| c == computed)
                            .unwrap_or(false);

                        if commitment_ok {
                            let plaintext_str =
                                String::from_utf8_lossy(&plaintext).to_string();
                            if let Err(e) = state.data.save_reveal(
                                rec.step_number,
                                blob_idx,
                                &format!("tlock:round:{target_round}"),
                                &plaintext_str,
                            ) {
                                error!(error = %e, "Failed to save tlock reveal");
                            }
                            blob.tlock_decrypted = Some(true);
                            info!(
                                step = rec.step_number,
                                blob = blob_idx,
                                round = target_round,
                                "Tlock blob auto-decrypted"
                            );
                        } else {
                            warn!(
                                step = rec.step_number,
                                blob = blob_idx,
                                "Tlock decryption succeeded but commitment mismatch"
                            );
                        }
                    }
                    Err(e) => {
                        error!(
                            step = rec.step_number,
                            blob = blob_idx,
                            round = target_round,
                            error = %e,
                            "Tlock decryption failed"
                        );
                    }
                }
            }
        }

        // Re-persist updated records (with tlock_decrypted flags)
        // Note: we just update the in-memory state; the reveals are on disk
        last_checked_round = target_round;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timelock_encrypt_decrypt_roundtrip() {
        // Use the actual drand quicknet public key
        let pk_hex = "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a";
        let pk = hex::decode(pk_hex).unwrap();

        let data = b"timelock secret message for future reveal";
        let round = 1000; // A past round (we'll use a known signature to decrypt)

        let encrypted = timelock_encrypt(data, &pk, round).expect("encrypt failed");

        assert!(!encrypted.tlock_ciphertext.is_empty());
        assert!(!encrypted.aes_ciphertext.is_empty());
        assert_eq!(
            encrypted.commitment,
            crate::merkle::sha256(data)
        );

        // We can't test full roundtrip without a real drand signature for this round.
        // The encrypt path is verified; decrypt is tested via the tlock crate's own tests.
        println!(
            "Timelock encrypt: {} bytes data -> {} bytes tlock ct + {} bytes aes ct",
            data.len(),
            encrypted.tlock_ciphertext.len(),
            encrypted.aes_ciphertext.len(),
        );
    }

    #[tokio::test]
    async fn drand_fetch_latest() {
        // This test requires network access to drand
        let client = match DrandClient::connect().await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Skipping drand test (no network?): {e}");
                return;
            }
        };

        let round = client.latest_round().await.expect("fetch latest");
        assert!(round > 0);
        println!("Drand latest round: {round}");

        let beacon = client.get_beacon(round).await.expect("fetch beacon");
        assert_eq!(beacon.round, round);
        assert!(!beacon.signature.is_empty());
        println!(
            "Beacon round {}: sig {} bytes",
            beacon.round,
            beacon.signature.len() / 2
        );
    }

    #[tokio::test]
    async fn timelock_full_roundtrip_with_drand() {
        // Full end-to-end: encrypt → fetch drand signature → decrypt
        let client = match DrandClient::connect().await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Skipping tlock roundtrip test (no network?): {e}");
                return;
            }
        };

        // Use the latest round (already available, so we can decrypt immediately)
        let round = client.latest_round().await.expect("fetch latest");
        let beacon = client.get_beacon(round).await.expect("fetch beacon");
        let signature = hex::decode(&beacon.signature).expect("decode sig");

        let data = b"tlock end-to-end test: this message was timelocked";
        let encrypted =
            timelock_encrypt(data, client.public_key(), round).expect("encrypt failed");

        let decrypted = timelock_decrypt(
            &encrypted.tlock_ciphertext,
            &encrypted.aes_ciphertext,
            &encrypted.nonce,
            &signature,
        )
        .expect("decrypt failed");

        assert_eq!(decrypted, data);
        println!("Tlock full roundtrip OK at round {round}");
    }

    const QUICKNET_PK: &str = "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a";
    /// Quicknet's beacon signature for round 1000.
    const ROUND_1000_SIG: &str = "b44679b9a59af2ec876b1a6b1ad52ea9b1615fc3982b19576350f93447cb1125e342b73a8dd2bacbe47e4b6b63ed5e39";

    #[test]
    fn file_keys_ending_in_zero_bytes_decrypt() {
        let pk = hex::decode(QUICKNET_PK).unwrap();
        let sig = hex::decode(ROUND_1000_SIG).unwrap();
        for zeros in [1, 2, 16] {
            let mut file_key = [7u8; 16];
            file_key[16 - zeros..].fill(0);
            let mut tlock_ct = Vec::new();
            tlock::encrypt(&mut tlock_ct, &file_key[..], &pk, 1000).unwrap();
            let aes_key: [u8; 32] = Sha256::digest(file_key).into();
            let (aes_ct, nonce) = crate::crypto::encrypt(&aes_key, b"hello");
            let plaintext = timelock_decrypt(&tlock_ct, &aes_ct, &nonce, &sig)
                .unwrap_or_else(|e| panic!("{zeros} trailing zeros: {e}"));
            assert_eq!(plaintext, b"hello");
        }
    }
}
