use reed_solomon_erasure::galois_8::ReedSolomon;

pub const DATA_SHARDS: usize = 8;
pub const PARITY_SHARDS: usize = 8;
pub const TOTAL_SHARDS: usize = DATA_SHARDS + PARITY_SHARDS;

/// Erasure-encode `data` into `TOTAL_SHARDS` chunks.
/// Any `DATA_SHARDS` of the returned chunks can reconstruct the original.
pub fn encode(data: &[u8]) -> Vec<Vec<u8>> {
    let rs = ReedSolomon::new(DATA_SHARDS, PARITY_SHARDS).expect("invalid RS params");

    // Pad data so it splits evenly into DATA_SHARDS chunks
    let shard_size = (data.len() + DATA_SHARDS - 1) / DATA_SHARDS;
    let padded_len = shard_size * DATA_SHARDS;
    let mut padded = data.to_vec();
    padded.resize(padded_len, 0);

    // Split into data shards + empty parity shards
    let mut shards: Vec<Vec<u8>> = padded
        .chunks(shard_size)
        .map(|c| c.to_vec())
        .collect();

    // Add empty parity shards
    for _ in 0..PARITY_SHARDS {
        shards.push(vec![0u8; shard_size]);
    }

    rs.encode(&mut shards).expect("RS encode failed");
    shards
}

/// Reconstruct original data from a partial set of chunks.
/// Pass `None` for missing chunks. Needs at least `DATA_SHARDS` present.
/// Returns the original data (without padding).
pub fn reconstruct(shards: &mut Vec<Option<Vec<u8>>>, original_len: usize) -> Result<Vec<u8>, String> {
    let rs = ReedSolomon::new(DATA_SHARDS, PARITY_SHARDS).expect("invalid RS params");
    rs.reconstruct(shards).map_err(|e| format!("reconstruct: {e}"))?;

    // Reassemble data shards
    let mut data = Vec::new();
    for shard in shards.iter().take(DATA_SHARDS) {
        if let Some(s) = shard {
            data.extend_from_slice(s);
        } else {
            return Err("shard still missing after reconstruct".into());
        }
    }
    data.truncate(original_len);
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrip() {
        let data = b"hello world, this is a test of erasure coding for data availability";
        let chunks = encode(data);
        assert_eq!(chunks.len(), TOTAL_SHARDS);

        // All chunks same size
        let shard_size = chunks[0].len();
        assert!(chunks.iter().all(|c| c.len() == shard_size));

        // Reconstruct with all shards present
        let mut shards: Vec<Option<Vec<u8>>> = chunks.iter().map(|c| Some(c.clone())).collect();
        let recovered = reconstruct(&mut shards, data.len()).unwrap();
        assert_eq!(&recovered, data);
    }

    #[test]
    fn reconstruct_with_missing_shards() {
        let data = b"erasure coding is powerful - drop half and still recover!";
        let chunks = encode(data);

        // Drop all parity shards — keep only data shards
        let mut shards: Vec<Option<Vec<u8>>> = chunks.iter().map(|c| Some(c.clone())).collect();
        for i in DATA_SHARDS..TOTAL_SHARDS {
            shards[i] = None;
        }
        let recovered = reconstruct(&mut shards, data.len()).unwrap();
        assert_eq!(&recovered, data);
    }

    #[test]
    fn reconstruct_with_alternating_missing() {
        let data = b"even with every other chunk missing, reconstruction works";
        let chunks = encode(data);

        // Drop every other shard (8 of 16 missing)
        let mut shards: Vec<Option<Vec<u8>>> = chunks.iter().map(|c| Some(c.clone())).collect();
        for i in (0..TOTAL_SHARDS).step_by(2) {
            shards[i] = None;
        }
        let recovered = reconstruct(&mut shards, data.len()).unwrap();
        assert_eq!(&recovered, data);
    }

    #[test]
    fn reconstruct_fails_with_too_many_missing() {
        let data = b"not enough shards";
        let chunks = encode(data);

        // Drop DATA_SHARDS + 1 shards (more than parity can cover)
        let mut shards: Vec<Option<Vec<u8>>> = chunks.iter().map(|c| Some(c.clone())).collect();
        for i in 0..=DATA_SHARDS {
            shards[i] = None;
        }
        assert!(reconstruct(&mut shards, data.len()).is_err());
    }
}
