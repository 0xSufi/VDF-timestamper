use std::fs;
use std::io::{BufRead, Write};
use std::path::PathBuf;

use crate::types::StepRecord;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct ChainState {
    pub genesis_timestamp: u64,
    pub step_count: usize,
    pub vdf_x_hex: String,
    pub vdf_y_hex: String,
}

pub struct DataDir {
    base: PathBuf,
}

impl DataDir {
    pub fn open(path: &str) -> Self {
        let base = PathBuf::from(path);
        fs::create_dir_all(&base).expect("failed to create data directory");
        DataDir { base }
    }

    fn state_path(&self) -> PathBuf {
        self.base.join("chain_state.json")
    }

    fn steps_path(&self) -> PathBuf {
        self.base.join("steps.jsonl")
    }

    pub fn save_chain_state(&self, state: &ChainState) -> Result<(), String> {
        let json = serde_json::to_string_pretty(state).map_err(|e| e.to_string())?;
        let tmp = self.state_path().with_extension("tmp");
        fs::write(&tmp, &json).map_err(|e| e.to_string())?;
        fs::rename(&tmp, self.state_path()).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn load_chain_state(&self) -> Option<ChainState> {
        let data = fs::read_to_string(self.state_path()).ok()?;
        serde_json::from_str(&data).ok()
    }

    pub fn append_step_record(&self, record: &StepRecord) -> Result<(), String> {
        let line = serde_json::to_string(record).map_err(|e| e.to_string())?;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.steps_path())
            .map_err(|e| e.to_string())?;
        writeln!(f, "{}", line).map_err(|e| e.to_string())?;
        Ok(())
    }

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

    fn reveal_path(&self, step: usize, blob_index: usize) -> PathBuf {
        self.base.join("reveals").join(format!("{step}_{blob_index}.json"))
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

    pub fn load_step_records(&self) -> Vec<StepRecord> {
        let Ok(file) = fs::File::open(self.steps_path()) else {
            return vec![];
        };
        std::io::BufReader::new(file)
            .lines()
            .filter_map(|line| line.ok())
            .filter_map(|line| serde_json::from_str(&line).ok())
            .collect()
    }
}
