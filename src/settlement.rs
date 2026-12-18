use std::collections::{BTreeMap, HashMap, HashSet};

use crate::sync::ChainTip;
use crate::types::{BlobSettlementStatus, ChainSummary, StepRecord};

/// A remote VDF chain tracked by this node.
#[derive(Debug, Clone)]
pub struct RemoteChain {
    pub node_id: String,
    pub node_name: Option<String>,
    pub genesis_timestamp: u64,
    pub iters_per_step: usize,
    pub steps: Vec<StepRecord>,
}

impl RemoteChain {
    pub fn new(
        node_id: String,
        genesis_timestamp: u64,
        iters_per_step: usize,
        node_name: Option<String>,
    ) -> Self {
        Self {
            node_id,
            node_name,
            genesis_timestamp,
            iters_per_step,
            steps: Vec::new(),
        }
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

    /// The end of our copy of a remote chain, or genesis if we have none of it.
    pub fn tip(&self, node_id: &str) -> ChainTip {
        self.remote_chains
            .get(node_id)
            .and_then(|c| c.steps.last())
            .map_or_else(ChainTip::genesis, ChainTip::after)
    }

    /// Check that a chain's fixed properties match the copy we have, if any.
    pub fn check_chain(
        &self,
        node_id: &str,
        genesis_timestamp: u64,
        iters_per_step: usize,
    ) -> Result<(), String> {
        match self.remote_chains.get(node_id) {
            Some(c)
                if c.genesis_timestamp != genesis_timestamp
                    || c.iters_per_step != iters_per_step =>
            {
                Err(format!(
                    "peer has switched to a different chain: genesis {genesis_timestamp}, {iters_per_step} iters; \
                     known chain has genesis {}, {} iters",
                    c.genesis_timestamp, c.iters_per_step
                ))
            }
            _ => Ok(()),
        }
    }

    /// Append an already verified step to a remote chain, which is created by its first
    /// step. A rejected step never leaves an empty chain behind: that would count as a
    /// chain of height 0 and hold up settlement.
    pub fn append_step(
        &mut self,
        node_id: &str,
        genesis_timestamp: u64,
        iters_per_step: usize,
        step: StepRecord,
    ) -> Result<(), String> {
        self.check_chain(node_id, genesis_timestamp, iters_per_step)?;
        let height = self.tip(node_id).height;
        if step.step_number != height {
            return Err(format!("expected step {height}, got {}", step.step_number));
        }
        self.remote_chains
            .entry(node_id.to_string())
            .or_insert_with(|| {
                RemoteChain::new(node_id.to_string(), genesis_timestamp, iters_per_step, None)
            })
            .steps
            .push(step);
        Ok(())
    }

    /// Compute settlement status for all known blobs across all chains.
    /// A blob is "settled" when:
    ///   - N >= 2 AND seen in >= ceil(N/2)+1 chains (strict majority), OR
    ///   - Aged: some chain that holds it has built more than K steps on top of it
    ///
    /// Age is measured within a chain that holds the blob, because step numbers of
    /// different chains are unrelated: comparing a blob's step in one chain with the
    /// height of another would let a new, short chain un-settle everything older.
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

        let heights: HashMap<&str, usize> = std::iter::once((local_node_id, local_steps.len()))
            .chain(
                self.remote_chains
                    .iter()
                    .map(|(id, c)| (id.as_str(), c.latest_step())),
            )
            .collect();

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
            .map(|(pos, (_, hash, seq_id, appearances))| {
                let unique_chains: HashSet<&str> =
                    appearances.iter().map(|(c, _)| c.as_str()).collect();
                let chain_count = unique_chains.len();

                let quorum_met = chain_count >= quorum;
                let age_met = appearances
                    .iter()
                    .any(|(chain, step)| heights[chain.as_str()] > step + self.settlement_delay_k);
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
    fn append_step_requires_the_next_step_of_the_same_chain() {
        let mut engine = SettlementEngine::new(6);
        let step = |n| make_step(n, vec![], "x", "y");

        // A missed first step must not create an empty chain
        assert!(engine.append_step("b", 1000, 1024, step(3)).is_err());
        assert!(engine.remote_chains.is_empty());

        engine.append_step("b", 1000, 1024, step(0)).unwrap();
        engine.append_step("b", 1000, 1024, step(1)).unwrap();
        assert_eq!(engine.tip("b").height, 2);
        assert!(engine.append_step("b", 1000, 1024, step(1)).is_err());
        assert!(engine.append_step("b", 1000, 1024, step(5)).is_err());

        // A different genesis or iteration count is a different chain
        assert!(engine.append_step("b", 2000, 1024, step(2)).is_err());
        assert!(engine.append_step("b", 1000, 512, step(2)).is_err());
        assert_eq!(engine.tip("b").height, 2);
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
        // "hello" at step 0: height 4 > 0+2, settled by age
        // "world" at step 1: height 4 > 1+2, settled by age
        assert!(statuses.iter().all(|s| s.settled));
        assert_eq!(statuses.len(), 2);
    }

    #[test]
    fn a_new_short_chain_does_not_unsettle_older_blobs() {
        let mut engine = SettlementEngine::new(2);
        let mut local_steps = vec![make_step(0, vec![make_blob("old", "seq1")], "x", "y")];
        local_steps.extend((1..10).map(|n| make_step(n, vec![], "x", "y")));
        let settled = |engine: &SettlementEngine, data: &str| {
            let hash = hex::encode(crate::merkle::sha256(data.as_bytes()));
            let statuses = engine.compute_settlement(&local_steps, "node-a");
            statuses
                .iter()
                .find(|s| s.blob_hash == hash)
                .unwrap()
                .settled
        };
        assert!(settled(&engine, "old"));

        // A peer starts its own chain, with a blob of its own
        let new = make_step(0, vec![make_blob("new", "seq2")], "x", "y");
        engine.append_step("node-b", 2000, 1024, new).unwrap();
        assert!(settled(&engine, "old"));
        // Its blob is in one chain of two and only one step deep there
        assert!(!settled(&engine, "new"));

        // Once the new chain has built more than K steps on top, that blob settles too
        for n in 1..=3 {
            let step = make_step(n, vec![], "x", "y");
            engine.append_step("node-b", 2000, 1024, step).unwrap();
        }
        assert!(settled(&engine, "new"));
    }

    #[test]
    fn settlement_two_chains_quorum() {
        let mut engine = SettlementEngine::new(100); // high K so age doesn't trigger

        let mut chain = RemoteChain::new("node-b".into(), 1000, 1024, None);
        chain
            .steps
            .push(make_step(0, vec![make_blob("hello", "seq1")], "x0", "y0"));
        chain.steps.push(make_step(1, vec![], "x1", "y1"));
        engine.remote_chains.insert("node-b".into(), chain);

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
