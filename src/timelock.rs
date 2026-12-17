use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use tracing::{error, info, warn};

use crate::types::{Blob, StepRecord};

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
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| format!("http client: {e}"))?;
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

/// Position of a blob: (index into step records, index into that step's blobs).
type BlobPos = (usize, usize);

/// Timelock blobs still waiting to be decrypted, grouped by drand round.
fn pending_by_round(
    records: &[StepRecord],
    given_up: &HashSet<BlobPos>,
) -> BTreeMap<u64, Vec<BlobPos>> {
    let mut pending: BTreeMap<u64, Vec<BlobPos>> = BTreeMap::new();
    for (step, rec) in records.iter().enumerate() {
        for (index, blob) in rec.blobs.iter().enumerate() {
            let Some(round) = blob.tlock_round else {
                continue;
            };
            if blob.tlock_decrypted != Some(true) && !given_up.contains(&(step, index)) {
                pending.entry(round).or_default().push((step, index));
            }
        }
    }
    pending
}

/// Decrypt a timelock blob and check the plaintext against its commitment.
/// The result depends only on the inputs, so a failure is permanent.
fn decrypt_blob(blob: &Blob, signature: &[u8]) -> Result<String, String> {
    let tlock_ct = blob
        .tlock_ciphertext_hex
        .as_deref()
        .and_then(|h| hex::decode(h).ok())
        .ok_or("missing or invalid tlock ciphertext")?;
    let aes_ct = hex::decode(&blob.data).map_err(|e| format!("decode AES ciphertext: {e}"))?;
    let nonce: [u8; 12] = blob
        .nonce_hex
        .as_deref()
        .and_then(|n| hex::decode(n).ok())
        .and_then(|n| n.try_into().ok())
        .ok_or("missing or invalid nonce")?;

    let plaintext = timelock_decrypt(&tlock_ct, &aes_ct, &nonce, signature)?;
    let commitment = hex::encode(crate::merkle::sha256(&plaintext));
    if blob.commitment_hex.as_deref() != Some(commitment.as_str()) {
        return Err("plaintext doesn't match its commitment".into());
    }
    Ok(String::from_utf8_lossy(&plaintext).to_string())
}

/// Fetch and decode the beacon signature for a round that has been published.
async fn fetch_signature(drand: &DrandClient, round: u64) -> Result<Vec<u8>, String> {
    let beacon = drand.get_beacon(round).await?;
    if beacon.round != round {
        return Err(format!("asked for round {round}, got {}", beacon.round));
    }
    hex::decode(&beacon.signature).map_err(|e| format!("decode beacon signature: {e}"))
}

/// Background task: poll drand and auto-decrypt tlock blobs when their rounds arrive.
pub async fn auto_decrypt_loop(state: std::sync::Arc<crate::api::AppState>) {
    let drand = loop {
        match DrandClient::connect().await {
            Ok(d) => break d,
            Err(e) => {
                warn!(error = %e, "Failed to connect to drand, retrying in 30s");
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        }
    };

    // The decrypted flag is only kept in memory. Restore it from saved reveals, so a
    // restart doesn't fetch every past round again.
    {
        let mut recs = state.step_records.lock().await;
        for rec in recs.iter_mut() {
            for (index, blob) in rec.blobs.iter_mut().enumerate() {
                if blob.tlock_round.is_some()
                    && state
                        .data
                        .load_reveal(rec.step_number, index)
                        .is_some_and(|(key, _)| key.starts_with("tlock:round:"))
                {
                    blob.tlock_decrypted = Some(true);
                }
            }
        }
    }

    // Blobs that can never be decrypted. Skipping them keeps one bad blob from holding
    // up the rest.
    let mut given_up: HashSet<BlobPos> = HashSet::new();

    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;

        let pending = pending_by_round(&state.step_records.lock().await, &given_up);
        if pending.is_empty() {
            continue;
        }

        let latest = match drand.latest_round().await {
            Ok(r) => r,
            Err(e) => {
                warn!(error = %e, "Failed to check drand latest round");
                continue;
            }
        };

        for (&round, blobs) in pending.range(..=latest) {
            if round == 0 {
                error!(count = blobs.len(), "Tlock blobs target round 0, which doesn't exist");
                given_up.extend(blobs);
                continue;
            }
            let signature = match fetch_signature(&drand, round).await {
                Ok(s) => s,
                Err(e) => {
                    // Possibly temporary: try again next pass, but don't hold up other rounds
                    warn!(round, error = %e, "Failed to fetch drand beacon");
                    continue;
                }
            };
            info!(round, count = blobs.len(), "Drand round available, auto-decrypting tlock blobs");

            for &(step, index) in blobs {
                let blob = state.step_records.lock().await[step].blobs[index].clone();
                let sig = signature.clone();
                // On a blocking thread: it's CPU work, and a panic on malformed input is
                // then reported as an error instead of ending this loop.
                let result = tokio::task::spawn_blocking(move || decrypt_blob(&blob, &sig))
                    .await
                    .unwrap_or_else(|e| Err(format!("decryption crashed: {e}")));

                let plaintext = match result {
                    Ok(p) => p,
                    Err(e) => {
                        error!(step, blob = index, round, error = %e, "Tlock blob can't be decrypted, skipping it");
                        given_up.insert((step, index));
                        continue;
                    }
                };
                if let Err(e) =
                    state
                        .data
                        .save_reveal(step, index, &format!("tlock:round:{round}"), &plaintext)
                {
                    error!(step, blob = index, error = %e, "Failed to save tlock reveal, will retry");
                    continue;
                }
                state.step_records.lock().await[step].blobs[index].tlock_decrypted = Some(true);
                info!(step, blob = index, round, "Tlock blob auto-decrypted");
            }
        }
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

    fn tlock_blob(round: u64, enc: &TimelockEncrypted) -> Blob {
        Blob {
            sequencer_id: "s1".into(),
            data: hex::encode(&enc.aes_ciphertext),
            received_at: 100,
            encrypted: true,
            nonce_hex: Some(hex::encode(enc.nonce)),
            commitment_hex: Some(hex::encode(enc.commitment)),
            tlock_ciphertext_hex: Some(hex::encode(&enc.tlock_ciphertext)),
            tlock_round: Some(round),
            tlock_decrypted: Some(false),
        }
    }

    fn step(step_number: usize, blobs: Vec<Blob>) -> StepRecord {
        StepRecord {
            step_number,
            vdf_x: String::new(),
            vdf_y: String::new(),
            merkle_root: String::new(),
            blobs,
            created_at: 0,
            da_chunk_root: None,
            da_total_chunks: None,
            da_data_chunks: None,
            da_original_len: None,
            kzg_commitment_hex: None,
            kzg_vk_hex: None,
            node_id: None,
        }
    }

    #[test]
    fn decrypt_blob_accepts_valid_and_rejects_bad() {
        let pk = hex::decode(QUICKNET_PK).unwrap();
        let sig = hex::decode(ROUND_1000_SIG).unwrap();
        let good = tlock_blob(1000, &timelock_encrypt(b"hello", &pk, 1000).unwrap());
        assert_eq!(decrypt_blob(&good, &sig).unwrap(), "hello");

        let mut truncated = good.clone();
        truncated.tlock_ciphertext_hex = Some("00".into());
        assert!(decrypt_blob(&truncated, &sig).is_err());

        let mut wrong_commitment = good.clone();
        wrong_commitment.commitment_hex = Some("00".repeat(32));
        assert!(decrypt_blob(&wrong_commitment, &sig).is_err());
    }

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

    #[test]
    fn undecryptable_blob_does_not_hide_other_rounds() {
        let pk = hex::decode(QUICKNET_PK).unwrap();
        let enc = timelock_encrypt(b"x", &pk, 1000).unwrap();
        let mut done = tlock_blob(7, &enc);
        done.tlock_decrypted = Some(true);
        let records = vec![
            step(0, vec![tlock_blob(10, &enc), tlock_blob(20, &enc)]),
            // Committed later but for an earlier round
            step(1, vec![done, tlock_blob(5, &enc)]),
        ];

        let pending = pending_by_round(&records, &HashSet::new());
        assert_eq!(pending.keys().copied().collect::<Vec<_>>(), [5, 10, 20]);

        let given_up = HashSet::from([(1, 1)]);
        let pending = pending_by_round(&records, &given_up);
        assert_eq!(pending[&10], [(0, 0)]);
        assert_eq!(pending[&20], [(0, 1)]);
        assert_eq!(pending.len(), 2);
    }
}
