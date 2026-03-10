use std::collections::{BTreeMap, HashMap, HashSet};

use crate::types::{BlobSettlementStatus, ChainSummary, StepRecord};

/// A remote VDF chain tracked by this node.
#[derive(Debug, Clone)]
pub struct RemoteChain {
    pub node_id: String,
    pub node_name: Option<String>,
    pub genesis_timestamp: u64,
    pub steps: Vec<StepRecord>,
}

impl RemoteChain {
    pub fn new(node_id: String, genesis_timestamp: u64, node_name: Option<String>) -> Self {
        Self {
            node_id,
            node_name,
            genesis_timestamp,
            steps: Vec::new(),
        }
    }

    /// Try to append a step, verifying VDF chain continuity.
    /// Returns Ok(()) if accepted, Err(reason) if rejected.
    pub fn try_append_step(
        &mut self,
        step: StepRecord,
        prev_vdf_x: &str,
        prev_vdf_y: &str,
    ) -> Result<(), String> {
        let expected_step = self.steps.len();
        if step.step_number != expected_step {
            return Err(format!(
                "expected step {expected_step}, got {}",
                step.step_number
            ));
        }

        // For subsequent steps, prev must match the last step's output
        if let Some(last) = self.steps.last() {
            if prev_vdf_x != last.vdf_x || prev_vdf_y != last.vdf_y {
                return Err(format!(
                    "VDF chain break at step {}: prev ({},{}) != last ({},{})",
                    step.step_number, prev_vdf_x, prev_vdf_y, last.vdf_x, last.vdf_y
                ));
            }
        }

        self.steps.push(step);
        Ok(())
    }

    pub fn latest_step(&self) -> usize {
        self.steps.len()
    }

    pub fn total_blobs(&self) -> usize {
        self.steps.iter().map(|s| s.blobs.len()).sum()
    }

    pub fn summary(&self) -> ChainSummary {
        ChainSummary {
            node_id: self.node_id.clone(),
            node_name: self.node_name.clone(),
            genesis_timestamp: self.genesis_timestamp,
            latest_step: self.latest_step(),
            total_blobs: self.total_blobs(),
            is_local: false,
        }
    }
}

/// Settlement engine: tracks remote chains and computes global blob ordering.
pub struct SettlementEngine {
    pub remote_chains: HashMap<String, RemoteChain>,
    pub settlement_delay_k: usize,
}

impl SettlementEngine {
    pub fn new(settlement_delay_k: usize) -> Self {
        Self {
            remote_chains: HashMap::new(),
            settlement_delay_k,
        }
    }

    /// Get or create a remote chain entry.
    pub fn get_or_create_chain(
        &mut self,
        node_id: &str,
        genesis_timestamp: u64,
        node_name: Option<String>,
    ) -> &mut RemoteChain {
        self.remote_chains
            .entry(node_id.to_string())
            .or_insert_with(|| {
                RemoteChain::new(node_id.to_string(), genesis_timestamp, node_name)
            })
    }

    /// Compute settlement status for all known blobs across all chains.
    /// A blob is "settled" when:
    ///   - N >= 2 AND seen in >= ceil(N/2)+1 chains (strict majority), OR
    ///   - Aged >= K steps (min chain height is at least K steps past the blob's step)
    ///
    /// With only 1 chain (no peers), quorum is impossible — blobs can only
    /// settle via age, preventing false settlement claims in single-node mode.
    pub fn compute_settlement(
        &self,
        local_steps: &[StepRecord],
        local_node_id: &str,
    ) -> Vec<BlobSettlementStatus> {
        let n_chains = 1 + self.remote_chains.len();
        // Strict majority: need > N/2 chains. With 1 chain, quorum is impossible.
        // With 2 chains, need 2. With 3 chains, need 2. With 4 chains, need 3.
        let quorum = if n_chains < 2 {
            usize::MAX // impossible — single chain can't achieve quorum
        } else {
            (n_chains / 2) + 1 // strict majority
        };

        // Collect all blob appearances: blob_hash -> (sequencer_id, [(chain_id, step_number)])
        let mut blob_map: BTreeMap<String, (String, Vec<(String, usize)>)> = BTreeMap::new();

        // Local chain blobs
        for step in local_steps {
            for blob in &step.blobs {
                let hash = hex::encode(crate::merkle::sha256(blob.data.as_bytes()));
                blob_map
                    .entry(hash)
                    .or_insert_with(|| (blob.sequencer_id.clone(), Vec::new()))
                    .1
                    .push((local_node_id.to_string(), step.step_number));
            }
        }

        // Remote chain blobs
        for (node_id, chain) in &self.remote_chains {
            for step in &chain.steps {
                for blob in &step.blobs {
                    let hash = hex::encode(crate::merkle::sha256(blob.data.as_bytes()));
                    blob_map
                        .entry(hash)
                        .or_insert_with(|| (blob.sequencer_id.clone(), Vec::new()))
                        .1
                        .push((node_id.clone(), step.step_number));
                }
            }
        }

        // Compute minimum chain height across all chains
        let local_height = local_steps.len();
        let min_height = std::iter::once(local_height)
            .chain(self.remote_chains.values().map(|c| c.latest_step()))
            .min()
            .unwrap_or(0);

        // Sort by (earliest_step, blob_hash) for deterministic global ordering
        let mut entries: Vec<(usize, String, String, Vec<(String, usize)>)> = blob_map
            .into_iter()
            .map(|(hash, (seq_id, appearances))| {
                let earliest_step = appearances.iter().map(|(_, s)| *s).min().unwrap_or(0);
                (earliest_step, hash, seq_id, appearances)
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));

        entries
            .into_iter()
            .enumerate()
            .map(|(pos, (earliest_step, hash, seq_id, appearances))| {
                let unique_chains: HashSet<&str> =
                    appearances.iter().map(|(c, _)| c.as_str()).collect();
                let chain_count = unique_chains.len();

                let quorum_met = chain_count >= quorum;
                let age_met = min_height > earliest_step + self.settlement_delay_k;
                let settled = quorum_met || age_met;

                BlobSettlementStatus {
                    blob_hash: hash,
                    sequencer_id: seq_id,
                    appearances,
                    global_position: if settled { Some(pos) } else { None },
                    settled,
                }
            })
            .collect()
    }

    /// Get chain summaries for all remote chains plus the local chain.
    pub fn chain_summaries(
        &self,
        local_node_id: &str,
        local_genesis: u64,
        local_steps: &[StepRecord],
        local_node_name: Option<&str>,
    ) -> Vec<ChainSummary> {
        let mut summaries = vec![ChainSummary {
            node_id: local_node_id.to_string(),
            node_name: local_node_name.map(String::from),
            genesis_timestamp: local_genesis,
            latest_step: local_steps.len(),
            total_blobs: local_steps.iter().map(|s| s.blobs.len()).sum(),
            is_local: true,
        }];
        for chain in self.remote_chains.values() {
            summaries.push(chain.summary());
        }
        summaries
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Blob;

    fn make_blob(data: &str, seq: &str) -> Blob {
        Blob {
            sequencer_id: seq.to_string(),
            data: data.to_string(),
            received_at: 100,
            encrypted: false,
            nonce_hex: None,
            commitment_hex: None,
            tlock_ciphertext_hex: None,
            tlock_round: None,
            tlock_decrypted: None,
        }
    }

    fn make_step(num: usize, blobs: Vec<Blob>, vdf_x: &str, vdf_y: &str) -> StepRecord {
        StepRecord {
            step_number: num,
            vdf_x: vdf_x.to_string(),
            vdf_y: vdf_y.to_string(),
            merkle_root: "root".to_string(),
            blobs,
            created_at: 100 + num as u64,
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
    fn remote_chain_append_validates_continuity() {
        let mut chain = RemoteChain::new("node-b".into(), 1000, None);

        // First step succeeds
        let step0 = make_step(0, vec![], "x0", "y0");
        assert!(chain
            .try_append_step(step0, "genesis_x", "genesis_y")
            .is_ok());

        // Second step with correct prev succeeds
        let step1 = make_step(1, vec![], "x1", "y1");
        assert!(chain.try_append_step(step1, "x0", "y0").is_ok());

        // Third step with wrong prev fails
        let step2 = make_step(2, vec![], "x2", "y2");
        assert!(chain
            .try_append_step(step2, "wrong_x", "wrong_y")
            .is_err());

        // Out-of-order step fails
        let step5 = make_step(5, vec![], "x5", "y5");
        assert!(chain.try_append_step(step5, "x1", "y1").is_err());
    }

    #[test]
    fn settlement_single_chain_no_quorum() {
        let engine = SettlementEngine::new(10); // high K so age doesn't trigger
        let local_steps = vec![
            make_step(0, vec![make_blob("hello", "seq1")], "x0", "y0"),
            make_step(1, vec![make_blob("world", "seq2")], "x1", "y1"),
            make_step(2, vec![], "x2", "y2"),
            make_step(3, vec![], "x3", "y3"),
        ];
        let statuses = engine.compute_settlement(&local_steps, "node-a");
        // With 1 chain, quorum is impossible — no blobs settled via quorum
        assert!(statuses.iter().all(|s| !s.settled));
        assert_eq!(statuses.len(), 2);
    }

    #[test]
    fn settlement_single_chain_age_settles() {
        let engine = SettlementEngine::new(2); // low K
        let local_steps = vec![
            make_step(0, vec![make_blob("hello", "seq1")], "x0", "y0"),
            make_step(1, vec![make_blob("world", "seq2")], "x1", "y1"),
            make_step(2, vec![], "x2", "y2"),
            make_step(3, vec![], "x3", "y3"),
        ];
        let statuses = engine.compute_settlement(&local_steps, "node-a");
        // "hello" at step 0: min_height=4 > 0+2, settled by age
        // "world" at step 1: min_height=4 > 1+2, settled by age
        assert!(statuses.iter().all(|s| s.settled));
        assert_eq!(statuses.len(), 2);
    }

    #[test]
    fn settlement_two_chains_quorum() {
        let mut engine = SettlementEngine::new(100); // high K so age doesn't trigger

        let chain = engine.get_or_create_chain("node-b", 1000, None);
        chain
            .steps
            .push(make_step(0, vec![make_blob("hello", "seq1")], "x0", "y0"));
        chain.steps.push(make_step(1, vec![], "x1", "y1"));

        let local_steps = vec![
            make_step(0, vec![make_blob("hello", "seq1")], "x0", "y0"),
            make_step(
                1,
                vec![make_blob("world", "seq2")],
                "x1",
                "y1",
            ),
        ];

        let statuses = engine.compute_settlement(&local_steps, "node-a");
        // 2 chains, quorum = 2. "hello" in both chains → settled.
        // "world" only in local → not settled.
        let hello = statuses.iter().find(|s| s.sequencer_id == "seq1").unwrap();
        let world = statuses.iter().find(|s| s.sequencer_id == "seq2").unwrap();
        assert!(hello.settled, "hello should be settled (in 2/2 chains)");
        assert!(!world.settled, "world should not be settled (in 1/2 chains)");
    }

    #[test]
    fn settlement_ordering_deterministic() {
        let engine = SettlementEngine::new(0);
        let local_steps = vec![make_step(
            0,
            vec![make_blob("bbb", "s1"), make_blob("aaa", "s2")],
            "x0",
            "y0",
        )];

        let statuses = engine.compute_settlement(&local_steps, "node-a");
        assert_eq!(statuses.len(), 2);
        // Both at step 0, tiebreak by blob_hash — both should have positions
        assert!(statuses[0].global_position.is_some());
        assert!(statuses[1].global_position.is_some());
        assert_ne!(statuses[0].global_position, statuses[1].global_position);
    }
}
