use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use sled::{
    transaction::{ConflictableTransactionError, TransactionError},
    Transactional,
};

use crate::types::{Blob, StepRecord};

/// A blob accepted but not yet committed to a step, with its on-disk queue id.
#[derive(Debug, Clone)]
pub struct QueuedBlob {
    pub id: u64,
    pub blob: Blob,
    /// Serialized size in bytes
    pub size: usize,
}

/// Take blobs from the front of the queue, up to `max_bytes` in total but at least one.
pub fn take_batch(queue: &mut Vec<QueuedBlob>, max_bytes: usize) -> Vec<QueuedBlob> {
    let mut bytes = 0;
    let fits = queue
        .iter()
        .take_while(|q| {
            bytes += q.size;
            bytes <= max_bytes
        })
        .count();
    let rest = queue.split_off(fits.max(1).min(queue.len()));
    std::mem::replace(queue, rest)
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ChainState {
    pub genesis_timestamp: u64,
    pub step_count: usize,
    pub vdf_x_hex: String,
    pub vdf_y_hex: String,
    #[serde(default = "default_iters")]
    pub iters_per_step: usize,
}

fn default_iters() -> usize {
    1024
}

/// Persistence layer backed by sled (chain state + step records) and filesystem (chunks, reveals).
///
/// Chain state and step records are written atomically via sled batch operations,
/// preventing data loss on crash between prove_step and disk persist.
#[derive(Clone)]
pub struct DataDir {
    db: sled::Db,
    /// Accepted but uncommitted blobs, keyed by big-endian id. Kept out of the main tree
    /// because sled rewrites a whole node per change: sharing nodes with step records,
    /// which can be megabytes each, would make every small queue write that expensive.
    queue: sled::Tree,
    base: PathBuf,
}

impl DataDir {
    pub fn open(path: &str) -> Result<Self, String> {
        let base = PathBuf::from(path);
        fs::create_dir_all(&base)
            .map_err(|e| format!("failed to create data directory '{path}': {e}"))?;
        let db = sled::open(base.join("db")).map_err(|e| {
            format!(
                "failed to open database at '{path}/db': {e}. \
                 If another instance is running, stop it first."
            )
        })?;
        let queue = db
            .open_tree("blob_queue")
            .map_err(|e| format!("failed to open blob queue at '{path}/db': {e}"))?;
        Ok(DataDir { db, queue, base })
    }

    /// Save chain state + step record, and drop the step's blobs from the on-disk queue,
    /// in a single sled transaction. This is the crash-safe write path: after a crash each blob
    /// is either still queued or committed, never both and never neither.
    pub fn save_step_atomic(
        &self,
        state: &ChainState,
        record: &StepRecord,
        queue_ids: &[u64],
    ) -> Result<(), String> {
        let state_bytes = serde_json::to_vec(state).map_err(|e| e.to_string())?;
        let record_bytes = serde_json::to_vec(record).map_err(|e| e.to_string())?;
        let step_key = format!("step:{:08}", record.step_number);

        let mut main_batch = sled::Batch::default();
        main_batch.insert("chain_state", state_bytes);
        main_batch.insert(step_key.as_bytes(), record_bytes);
        let mut queue_batch = sled::Batch::default();
        for id in queue_ids {
            queue_batch.remove(&id.to_be_bytes());
        }

        (&*self.db, &self.queue)
            .transaction(|(main, queue)| {
                main.apply_batch(&main_batch)?;
                queue.apply_batch(&queue_batch)?;
                Ok::<(), ConflictableTransactionError<()>>(())
            })
            .map_err(|e| match e {
                TransactionError::Storage(e) => e.to_string(),
                TransactionError::Abort(()) => "transaction aborted".to_string(),
            })?;
        self.db.flush().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Durably add a blob to the on-disk queue. Once this returns `Ok`, the blob
    /// survives a crash.
    ///
    /// Blocks on disk I/O. Don't switch this to sled's `flush_async`: it runs on the same
    /// thread pool sled uses to write its log, so a few concurrent calls deadlock the
    /// database.
    pub fn enqueue_blob(&self, blob: Blob) -> Result<QueuedBlob, String> {
        let bytes = serde_json::to_vec(&blob).map_err(|e| e.to_string())?;
        let id = self.db.generate_id().map_err(|e| e.to_string())?;
        let key = id.to_be_bytes();
        let size = bytes.len();
        self.queue
            .insert(key, bytes)
            .map_err(|e| e.to_string())?;
        if let Err(e) = self.db.flush() {
            // The caller will report failure, so try not to commit the blob later.
            let _ = self.queue.remove(key);
            return Err(e.to_string());
        }
        Ok(QueuedBlob { id, blob, size })
    }

    /// Load blobs accepted but not yet committed, oldest first.
    pub fn load_queue(&self) -> Result<Vec<QueuedBlob>, String> {
        self.queue
            .iter()
            .map(|item| {
                let (key, value) = item.map_err(|e| format!("read blob queue: {e}"))?;
                let id = u64::from_be_bytes(
                    key.as_ref()
                        .try_into()
                        .map_err(|_| "invalid blob queue key".to_string())?,
                );
                let blob = serde_json::from_slice(&value)
                    .map_err(|e| format!("parse queued blob {id}: {e}"))?;
                Ok(QueuedBlob {
                    id,
                    blob,
                    size: value.len(),
                })
            })
            .collect()
    }

    /// Save chain state only (used for initial genesis write).
    pub fn save_chain_state(&self, state: &ChainState) -> Result<(), String> {
        let bytes = serde_json::to_vec(state).map_err(|e| e.to_string())?;
        self.db
            .insert("chain_state", bytes)
            .map_err(|e| e.to_string())?;
        self.db.flush().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Load the saved chain state. `Ok(None)` means nothing was ever saved;
    /// unreadable state is an error, so callers can't mistake it for a new chain.
    pub fn load_chain_state(&self) -> Result<Option<ChainState>, String> {
        match self.db.get("chain_state") {
            Ok(None) => Ok(None),
            Ok(Some(bytes)) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| format!("parse chain state: {e}")),
            Err(e) => Err(format!("read chain state: {e}")),
        }
    }

    /// Load all step records in order, failing on the first unreadable one.
    pub fn load_step_records(&self) -> Result<Vec<StepRecord>, String> {
        self.db
            .scan_prefix("step:")
            .map(|item| {
                let (key, value) = item.map_err(|e| format!("read step records: {e}"))?;
                serde_json::from_slice(&value)
                    .map_err(|e| format!("parse {}: {e}", String::from_utf8_lossy(&key)))
            })
            .collect()
    }

    // -- Filesystem-based storage for large binary data --

    fn chunks_dir(&self, step: usize) -> PathBuf {
        self.base.join("chunks").join(step.to_string())
    }

    pub fn save_chunks(&self, step: usize, chunks: &[Vec<u8>]) -> Result<(), String> {
        let dir = self.chunks_dir(step);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        for (i, chunk) in chunks.iter().enumerate() {
            let path = dir.join(format!("{i}.bin"));
            fs::write(&path, chunk).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub fn load_chunk(&self, step: usize, index: usize) -> Option<Vec<u8>> {
        let path = self.chunks_dir(step).join(format!("{index}.bin"));
        fs::read(path).ok()
    }

    pub fn load_all_chunks(&self, step: usize, count: usize) -> Option<Vec<Vec<u8>>> {
        let mut chunks = Vec::with_capacity(count);
        for i in 0..count {
            chunks.push(self.load_chunk(step, i)?);
        }
        Some(chunks)
    }

    pub fn save_kzg_proof(&self, step: usize, index: usize, proof: &[u8]) -> Result<(), String> {
        let dir = self.chunks_dir(step);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let path = dir.join(format!("{index}.kzg"));
        fs::write(&path, proof).map_err(|e| e.to_string())
    }

    pub fn load_kzg_proof(&self, step: usize, index: usize) -> Option<Vec<u8>> {
        let path = self.chunks_dir(step).join(format!("{index}.kzg"));
        fs::read(path).ok()
    }

    pub fn save_kzg_eval_point(&self, step: usize, index: usize, pt: &[u8]) -> Result<(), String> {
        let dir = self.chunks_dir(step);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let path = dir.join(format!("{index}.eval"));
        fs::write(&path, pt).map_err(|e| e.to_string())
    }

    pub fn load_kzg_eval_point(&self, step: usize, index: usize) -> Option<Vec<u8>> {
        let path = self.chunks_dir(step).join(format!("{index}.eval"));
        fs::read(path).ok()
    }

    fn reveal_path(&self, step: usize, blob_index: usize) -> PathBuf {
        self.base
            .join("reveals")
            .join(format!("{step}_{blob_index}.json"))
    }

    pub fn save_reveal(
        &self,
        step: usize,
        blob_index: usize,
        key_hex: &str,
        plaintext: &str,
    ) -> Result<(), String> {
        let dir = self.base.join("reveals");
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let data = serde_json::json!({
            "key_hex": key_hex,
            "plaintext": plaintext,
        });
        fs::write(self.reveal_path(step, blob_index), data.to_string())
            .map_err(|e| e.to_string())
    }

    pub fn load_reveal(&self, step: usize, blob_index: usize) -> Option<(String, String)> {
        let data = fs::read_to_string(self.reveal_path(step, blob_index)).ok()?;
        let v: serde_json::Value = serde_json::from_str(&data).ok()?;
        Some((
            v["key_hex"].as_str()?.to_string(),
            v["plaintext"].as_str()?.to_string(),
        ))
    }

    // -- Remote chain persistence for P2P --

    /// Save steps of a remote node's chain, along with the chain's metadata.
    /// Key format: `remote:{node_id}:step:{step_number:08}`
    pub fn save_remote_steps(
        &self,
        node_id: &str,
        genesis_timestamp: u64,
        iters_per_step: usize,
        records: &[StepRecord],
    ) -> Result<(), String> {
        let mut batch = sled::Batch::default();
        let meta = serde_json::json!({
            "node_id": node_id,
            "genesis_timestamp": genesis_timestamp,
            "node_name": null,
            "iters_per_step": iters_per_step,
        });
        batch.insert(
            format!("remote:{node_id}:meta").as_bytes(),
            serde_json::to_vec(&meta).map_err(|e| e.to_string())?,
        );
        for record in records {
            batch.insert(
                format!("remote:{node_id}:step:{:08}", record.step_number).as_bytes(),
                serde_json::to_vec(record).map_err(|e| e.to_string())?,
            );
        }
        self.db.apply_batch(batch).map_err(|e| e.to_string())?;
        self.db.flush().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Load all step records for a remote node, sorted by step number.
    pub fn load_remote_steps(&self, node_id: &str) -> Vec<StepRecord> {
        let prefix = format!("remote:{node_id}:step:");
        self.db
            .scan_prefix(prefix.as_bytes())
            .filter_map(|r| r.ok())
            .filter_map(|(_, v)| serde_json::from_slice(&v).ok())
            .collect()
    }

    /// List all known remote node IDs.
    pub fn list_remote_nodes(&self) -> Vec<String> {
        let mut nodes = std::collections::HashSet::new();
        for item in self.db.scan_prefix(b"remote:") {
            if let Ok((key, _)) = item {
                let key_str = String::from_utf8_lossy(&key);
                // Key format: remote:{node_id}:step:{num} or remote:{node_id}:meta
                if let Some(rest) = key_str.strip_prefix("remote:") {
                    if let Some(node_id) = rest.split(':').next() {
                        nodes.insert(node_id.to_string());
                    }
                }
            }
        }
        nodes.into_iter().collect()
    }

    /// Load metadata for a remote chain: (genesis_timestamp, node_name, iters_per_step).
    pub fn load_remote_chain_meta(&self, node_id: &str) -> Option<(u64, Option<String>, Option<usize>)> {
        let key = format!("remote:{node_id}:meta");
        let bytes = self.db.get(key.as_bytes()).ok()??;
        let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        let genesis = v["genesis_timestamp"].as_u64()?;
        let name = v["node_name"].as_str().map(String::from);
        let iters = v["iters_per_step"].as_u64().map(|i| i as usize);
        Some((genesis, name, iters))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn tmp_data_dir() -> DataDir {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = format!("/tmp/vdf-sled-test-{}-{}", std::process::id(), n);
        DataDir::open(&path).unwrap()
    }

    /// Close and reopen a data directory. Retries because sled can release its file lock
    /// slightly after the last handle is dropped.
    fn reopen(dd: DataDir) -> DataDir {
        let path = dd.base.to_str().unwrap().to_string();
        drop(dd);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match DataDir::open(&path) {
                Ok(dd) => return dd,
                Err(e) if std::time::Instant::now() > deadline => panic!("{e}"),
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(50)),
            }
        }
    }

    #[test]
    fn chain_state_roundtrip() {
        let dd = tmp_data_dir();
        let state = ChainState {
            genesis_timestamp: 1000,
            step_count: 5,
            vdf_x_hex: "aa".into(),
            vdf_y_hex: "bb".into(),
            iters_per_step: 1024,
        };
        dd.save_chain_state(&state).unwrap();
        let loaded = dd.load_chain_state().unwrap().unwrap();
        assert_eq!(loaded.step_count, 5);
        assert_eq!(loaded.genesis_timestamp, 1000);
    }

    #[test]
    fn atomic_step_save() {
        let dd = tmp_data_dir();
        let state = ChainState {
            genesis_timestamp: 1000,
            step_count: 1,
            vdf_x_hex: "xx".into(),
            vdf_y_hex: "yy".into(),
            iters_per_step: 1024,
        };
        let record = StepRecord {
            step_number: 0,
            vdf_x: "xx".into(),
            vdf_y: "yy".into(),
            merkle_root: "rr".into(),
            blobs: vec![Blob {
                sequencer_id: "s1".into(),
                data: "hello".into(),
                received_at: 100,
                encrypted: false,
                nonce_hex: None,
                commitment_hex: None,
                tlock_ciphertext_hex: None,
                tlock_round: None,
                tlock_decrypted: None,
            }],
            created_at: 100,
            da_chunk_root: None,
            da_total_chunks: None,
            da_data_chunks: None,
            da_original_len: None,
            kzg_commitment_hex: None,
            kzg_vk_hex: None,
            node_id: None,
        };
        dd.save_step_atomic(&state, &record, &[]).unwrap();

        let loaded_state = dd.load_chain_state().unwrap().unwrap();
        assert_eq!(loaded_state.step_count, 1);

        let records = dd.load_step_records().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].blobs[0].data, "hello");
    }

    #[test]
    fn step_records_preserve_order() {
        let dd = tmp_data_dir();
        for i in 0..5 {
            let state = ChainState {
                genesis_timestamp: 1000,
                step_count: i + 1,
                vdf_x_hex: format!("x{i}"),
                vdf_y_hex: format!("y{i}"),
                iters_per_step: 1024,
            };
            let record = StepRecord {
                step_number: i,
                vdf_x: format!("x{i}"),
                vdf_y: format!("y{i}"),
                merkle_root: format!("r{i}"),
                blobs: vec![],
                created_at: 100 + i as u64,
                da_chunk_root: None,
                da_total_chunks: None,
                da_data_chunks: None,
                da_original_len: None,
                kzg_commitment_hex: None,
                kzg_vk_hex: None,
                node_id: None,
            };
            dd.save_step_atomic(&state, &record, &[]).unwrap();
        }

        let records = dd.load_step_records().unwrap();
        assert_eq!(records.len(), 5);
        for (i, r) in records.iter().enumerate() {
            assert_eq!(r.step_number, i);
        }
    }

    fn test_blob(data: &str) -> Blob {
        Blob {
            sequencer_id: "s1".into(),
            data: data.into(),
            received_at: 100,
            encrypted: false,
            nonce_hex: None,
            commitment_hex: None,
            tlock_ciphertext_hex: None,
            tlock_round: None,
            tlock_decrypted: None,
        }
    }

    #[test]
    fn queued_blobs_survive_reopen_until_committed() {
        let dd = tmp_data_dir();
        let a = dd.enqueue_blob(test_blob("a")).unwrap();
        let b = dd.enqueue_blob(test_blob("b")).unwrap();

        let dd = reopen(dd);
        let queue = dd.load_queue().unwrap();
        let data: Vec<_> = queue.iter().map(|q| q.blob.data.as_str()).collect();
        assert_eq!(data, ["a", "b"]);

        // Committing "a" removes it from the queue and leaves "b" alone.
        let state = ChainState {
            genesis_timestamp: 1000,
            step_count: 1,
            vdf_x_hex: "xx".into(),
            vdf_y_hex: "yy".into(),
            iters_per_step: 1024,
        };
        let record = StepRecord {
            step_number: 0,
            vdf_x: "xx".into(),
            vdf_y: "yy".into(),
            merkle_root: "rr".into(),
            blobs: vec![a.blob],
            created_at: 100,
            da_chunk_root: None,
            da_total_chunks: None,
            da_data_chunks: None,
            da_original_len: None,
            kzg_commitment_hex: None,
            kzg_vk_hex: None,
            node_id: None,
        };
        dd.save_step_atomic(&state, &record, &[a.id]).unwrap();

        let dd = reopen(dd);
        let queue = dd.load_queue().unwrap();
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].id, b.id);
        assert_eq!(dd.load_step_records().unwrap()[0].blobs[0].data, "a");
    }

    /// Concurrent enqueues racing with step commits must neither hang nor lose blobs.
    #[test]
    fn concurrent_enqueue_and_commit() {
        const WRITERS: usize = 32;
        const PER_WRITER: usize = 50;
        let dd = tmp_data_dir();
        let (tx, rx) = std::sync::mpsc::channel();
        for w in 0..WRITERS {
            let (dd, tx) = (dd.clone(), tx.clone());
            std::thread::spawn(move || {
                for i in 0..PER_WRITER {
                    tx.send(dd.enqueue_blob(test_blob(&format!("{w}-{i}"))).unwrap())
                        .unwrap();
                }
            });
        }
        drop(tx);

        let mut committed = 0;
        let mut step = 0;
        while committed < WRITERS * PER_WRITER {
            let first = rx
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("enqueue hung");
            let batch: Vec<QueuedBlob> = std::iter::once(first).chain(rx.try_iter()).collect();
            let ids: Vec<u64> = batch.iter().map(|q| q.id).collect();
            let state = ChainState {
                genesis_timestamp: 1000,
                step_count: step + 1,
                vdf_x_hex: "xx".into(),
                vdf_y_hex: "yy".into(),
                iters_per_step: 1024,
            };
            let record = StepRecord {
                step_number: step,
                vdf_x: "xx".into(),
                vdf_y: "yy".into(),
                merkle_root: "rr".into(),
                blobs: batch.into_iter().map(|q| q.blob).collect(),
                created_at: 100,
                da_chunk_root: None,
                da_total_chunks: None,
                da_data_chunks: None,
                da_original_len: None,
                kzg_commitment_hex: None,
                kzg_vk_hex: None,
                node_id: None,
            };
            dd.save_step_atomic(&state, &record, &ids).unwrap();
            committed += ids.len();
            step += 1;
        }

        assert!(dd.load_queue().unwrap().is_empty());
        let saved: std::collections::HashSet<String> = dd
            .load_step_records()
            .unwrap()
            .into_iter()
            .flat_map(|r| r.blobs)
            .map(|b| b.data)
            .collect();
        assert_eq!(saved.len(), WRITERS * PER_WRITER);
    }

    #[test]
    fn take_batch_respects_size_and_order() {
        let mut queue: Vec<QueuedBlob> = [40, 40, 40, 500, 10]
            .iter()
            .enumerate()
            .map(|(i, &size)| QueuedBlob {
                id: i as u64,
                blob: test_blob("x"),
                size,
            })
            .collect();
        let mut batches = Vec::new();
        while !queue.is_empty() {
            let batch = take_batch(&mut queue, 100);
            batches.push(batch.iter().map(|q| q.id).collect::<Vec<_>>());
        }
        // The oversized blob still gets a batch of its own
        assert_eq!(batches, [vec![0, 1], vec![2], vec![3], vec![4]]);
    }
}
