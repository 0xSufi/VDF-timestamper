//! Integration test: tlock encrypt/decrypt roundtrip against live drand quicknet.
//!
//! This test is NON-DETERMINISTIC — it requires network access to api.drand.sh
//! and depends on the drand beacon being available. It should be run separately
//! from the deterministic test suite.
//!
//! Run with: cargo test --test tlock_drand_integration -- --nocapture
//!
//! The test encrypts data to the latest available drand round, fetches the
//! beacon signature, and decrypts — verifying the full hybrid tlock+AES-GCM
//! pipeline against the production drand quicknet.

const DRAND_CHAIN_HASH: &str =
    "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971";
const DRAND_API: &str = "https://api.drand.sh";

#[derive(serde::Deserialize)]
struct DrandChainInfo {
    public_key: String,
    period: u64,
    genesis_time: u64,
}

#[derive(serde::Deserialize)]
struct DrandBeacon {
    round: u64,
    signature: String,
}

async fn drand_connect() -> Result<(Vec<u8>, u64, u64), String> {
    let url = format!("{DRAND_API}/{DRAND_CHAIN_HASH}/info");
    let info: DrandChainInfo = reqwest::get(&url)
        .await
        .map_err(|e| format!("drand connect: {e}"))?
        .json()
        .await
        .map_err(|e| format!("drand parse: {e}"))?;
    let pk = hex::decode(&info.public_key).map_err(|e| format!("decode pk: {e}"))?;
    Ok((pk, info.period, info.genesis_time))
}

async fn drand_latest() -> Result<DrandBeacon, String> {
    let url = format!("{DRAND_API}/{DRAND_CHAIN_HASH}/public/latest");
    reqwest::get(&url)
        .await
        .map_err(|e| format!("drand latest: {e}"))?
        .json()
        .await
        .map_err(|e| format!("drand parse: {e}"))
}

async fn drand_beacon(round: u64) -> Result<DrandBeacon, String> {
    let url = format!("{DRAND_API}/{DRAND_CHAIN_HASH}/public/{round}");
    reqwest::get(&url)
        .await
        .map_err(|e| format!("drand fetch round {round}: {e}"))?
        .json()
        .await
        .map_err(|e| format!("drand parse round {round}: {e}"))
}

/// Full roundtrip: encrypt to a past drand round, fetch its signature, decrypt.
/// Verifies the hybrid tlock + AES-GCM pipeline against production drand quicknet.
#[tokio::test]
async fn tlock_roundtrip_against_live_drand() {
    let (pk, _period, _genesis) = match drand_connect().await {
        Ok(info) => info,
        Err(e) => {
            eprintln!("SKIPPED: drand unavailable ({e})");
            return;
        }
    };

    // Use the latest round (already emitted, so we can decrypt immediately)
    let latest = match drand_latest().await {
        Ok(b) => b,
        Err(e) => {
            eprintln!("SKIPPED: cannot fetch latest round ({e})");
            return;
        }
    };

    let round = latest.round;
    let signature = hex::decode(&latest.signature).expect("decode signature");

    println!("Testing against drand quicknet round {round}");

    // Test with multiple message sizes
    let test_messages: Vec<Vec<u8>> = vec![
        b"short".to_vec(),
        b"a medium-length message for tlock integration testing".to_vec(),
        vec![0xAB; 1024],  // 1 KB binary data
        vec![0u8; 0],      // empty message
    ];

    for (i, plaintext) in test_messages.iter().enumerate() {
        // Encrypt: generate random file key, tlock-encrypt it, AES-GCM encrypt data
        let encrypted = vdf_timestamper::timelock::timelock_encrypt(
            plaintext, &pk, round,
        )
        .unwrap_or_else(|e| panic!("encrypt failed for message {i}: {e}"));

        // Verify commitment
        let expected_commitment = vdf_timestamper::merkle::sha256(plaintext);
        assert_eq!(
            encrypted.commitment, expected_commitment,
            "commitment mismatch for message {i}"
        );

        // Verify ciphertext is non-empty (or matches empty plaintext behavior)
        assert!(
            !encrypted.tlock_ciphertext.is_empty(),
            "tlock ciphertext empty for message {i}"
        );
        assert!(
            !encrypted.aes_ciphertext.is_empty() || plaintext.is_empty(),
            "aes ciphertext empty for non-empty message {i}"
        );

        // Decrypt using the beacon signature
        let decrypted = vdf_timestamper::timelock::timelock_decrypt(
            &encrypted.tlock_ciphertext,
            &encrypted.aes_ciphertext,
            &encrypted.nonce,
            &signature,
        )
        .unwrap_or_else(|e| panic!("decrypt failed for message {i}: {e}"));

        assert_eq!(
            decrypted, *plaintext,
            "roundtrip mismatch for message {i} (len={})",
            plaintext.len()
        );

        println!(
            "  message {i}: {len} bytes -> {tlock_len} tlock + {aes_len} aes -> roundtrip OK",
            len = plaintext.len(),
            tlock_len = encrypted.tlock_ciphertext.len(),
            aes_len = encrypted.aes_ciphertext.len(),
        );
    }

    println!("All {} messages roundtripped successfully at round {round}", test_messages.len());
}

/// Verify that decryption with a wrong round's signature fails.
/// Note: the tlock crate panics internally on wrong signatures (assertion in ibe.rs),
/// so we catch the panic to verify the rejection.
#[tokio::test]
async fn tlock_wrong_round_signature_rejected() {
    let (pk, _period, _genesis) = match drand_connect().await {
        Ok(info) => info,
        Err(e) => {
            eprintln!("SKIPPED: drand unavailable ({e})");
            return;
        }
    };

    let latest = match drand_latest().await {
        Ok(b) => b,
        Err(e) => {
            eprintln!("SKIPPED: cannot fetch latest round ({e})");
            return;
        }
    };

    // Encrypt to round N
    let target_round = latest.round;
    let plaintext = b"this message is locked to a specific round";
    let encrypted = vdf_timestamper::timelock::timelock_encrypt(
        plaintext, &pk, target_round,
    )
    .expect("encrypt failed");

    // Try to decrypt with a different round's signature
    let wrong_round = if target_round > 1 { target_round - 1 } else { target_round + 1 };
    let wrong_beacon = match drand_beacon(wrong_round).await {
        Ok(b) => b,
        Err(e) => {
            eprintln!("SKIPPED: cannot fetch wrong round beacon ({e})");
            return;
        }
    };
    let wrong_signature = hex::decode(&wrong_beacon.signature).expect("decode wrong sig");

    // The tlock crate panics on wrong signatures (internal assertion in ibe.rs),
    // so we use catch_unwind. Either a panic or an Err result means correct rejection.
    let tlock_ct = encrypted.tlock_ciphertext.clone();
    let aes_ct = encrypted.aes_ciphertext.clone();
    let nonce = encrypted.nonce;
    let wrong_sig = wrong_signature.clone();

    let result = std::panic::catch_unwind(move || {
        vdf_timestamper::timelock::timelock_decrypt(
            &tlock_ct,
            &aes_ct,
            &nonce,
            &wrong_sig,
        )
    });

    match result {
        Err(_) => {
            // Panicked — tlock internally asserted on wrong signature
            println!(
                "Correctly rejected (panic): encrypted for round {target_round}, tried round {wrong_round}"
            );
        }
        Ok(Err(_)) => {
            // Returned error — clean rejection
            println!(
                "Correctly rejected (error): encrypted for round {target_round}, tried round {wrong_round}"
            );
        }
        Ok(Ok(decrypted)) => {
            // If somehow decrypted, the plaintext should be wrong (AES key mismatch)
            assert_ne!(
                decrypted.as_slice(), plaintext,
                "wrong round signature should not produce correct plaintext"
            );
            println!(
                "Decrypted but wrong plaintext: encrypted for round {target_round}, tried round {wrong_round}"
            );
        }
    }
}

/// Verify that the drand chain info is consistent and the public key
/// matches the expected quicknet parameters.
#[tokio::test]
async fn drand_chain_info_consistency() {
    let (pk, period, genesis_time) = match drand_connect().await {
        Ok(info) => info,
        Err(e) => {
            eprintln!("SKIPPED: drand unavailable ({e})");
            return;
        }
    };

    // Quicknet has 3-second rounds
    assert_eq!(period, 3, "drand quicknet period should be 3 seconds");

    // Public key should be a valid BLS12-381 G2 point (96 bytes compressed)
    assert_eq!(pk.len(), 96, "drand quicknet public key should be 96 bytes (BLS12-381 G2)");

    // Genesis time should be in the past
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(genesis_time < now, "genesis_time should be in the past");

    // Compute expected current round and verify it's reasonable
    let expected_round = (now - genesis_time) / period + 1;
    let latest = match drand_latest().await {
        Ok(b) => b,
        Err(e) => {
            eprintln!("SKIPPED: cannot fetch latest round ({e})");
            return;
        }
    };

    // Latest round should be within a few rounds of our estimate
    let diff = if latest.round > expected_round {
        latest.round - expected_round
    } else {
        expected_round - latest.round
    };
    assert!(
        diff < 10,
        "latest round {} differs from expected {} by {diff} (>10 rounds off)",
        latest.round, expected_round
    );

    println!(
        "drand quicknet: period={}s, genesis={genesis_time}, pk={}B, latest_round={}, expected_round={expected_round}",
        period, pk.len(), latest.round
    );
}

/// Verify that tlock ciphertext is non-malleable — flipping a byte causes
/// decryption to fail.
#[tokio::test]
async fn tlock_ciphertext_tamper_detection() {
    let (pk, _period, _genesis) = match drand_connect().await {
        Ok(info) => info,
        Err(e) => {
            eprintln!("SKIPPED: drand unavailable ({e})");
            return;
        }
    };

    let latest = match drand_latest().await {
        Ok(b) => b,
        Err(e) => {
            eprintln!("SKIPPED: cannot fetch latest round ({e})");
            return;
        }
    };

    let signature = hex::decode(&latest.signature).expect("decode signature");

    let plaintext = b"tamper detection test for tlock ciphertext integrity";
    let encrypted = vdf_timestamper::timelock::timelock_encrypt(
        plaintext, &pk, latest.round,
    )
    .expect("encrypt failed");

    // First verify the untampered version works
    let ok = vdf_timestamper::timelock::timelock_decrypt(
        &encrypted.tlock_ciphertext,
        &encrypted.aes_ciphertext,
        &encrypted.nonce,
        &signature,
    );
    assert!(ok.is_ok(), "untampered decrypt should succeed");
    assert_eq!(ok.unwrap(), plaintext);

    // Flip one byte in the tlock ciphertext
    let mut tampered_tlock = encrypted.tlock_ciphertext.clone();
    // Flip a byte near the middle to avoid header bytes
    let flip_pos = tampered_tlock.len() / 2;
    tampered_tlock[flip_pos] ^= 0xFF;

    let result = vdf_timestamper::timelock::timelock_decrypt(
        &tampered_tlock,
        &encrypted.aes_ciphertext,
        &encrypted.nonce,
        &signature,
    );

    // Should fail — either tlock returns garbage key (causing AES auth fail) or errors
    match &result {
        Err(_) => println!("Tampered tlock ciphertext correctly rejected (tlock error)"),
        Ok(decrypted) => {
            // If tlock somehow decrypted (returned wrong key), AES should have caught it
            // But if we get here, the data should at least be wrong
            assert_ne!(
                decrypted.as_slice(), plaintext,
                "tampered tlock ciphertext should not produce correct plaintext"
            );
            println!("Tampered tlock ciphertext produced wrong plaintext (AES key mismatch)");
        }
    }

    // Flip one byte in the AES ciphertext
    let mut tampered_aes = encrypted.aes_ciphertext.clone();
    tampered_aes[0] ^= 0xFF;

    let result = vdf_timestamper::timelock::timelock_decrypt(
        &encrypted.tlock_ciphertext,
        &tampered_aes,
        &encrypted.nonce,
        &signature,
    );

    assert!(
        result.is_err(),
        "tampered AES ciphertext should be rejected by AEAD tag"
    );
    println!("Tampered AES ciphertext correctly rejected by AEAD");
}
