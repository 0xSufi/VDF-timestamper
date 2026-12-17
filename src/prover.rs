use ff::{Field, PrimeField};
use nova_snark::{
    nova::{CompressedSNARK, PublicParams, RecursiveSNARK, VerifierKey},
    provider::{Bn256EngineKZG, GrumpkinEngine},
    traits::{snark::RelaxedR1CSSNARKTrait, Engine},
};
use std::time::Instant;
use tracing::info;

use crate::circuit::{TimestampCircuit, VdfIteration};
use crate::persist::{ChainState, DataDir};
use crate::types::StepRecord;

pub type E1 = Bn256EngineKZG;
pub type E2 = GrumpkinEngine;
type EE1 = nova_snark::provider::mercury::EvaluationEngine<E1>;
type EE2 = nova_snark::provider::ipa_pc::EvaluationEngine<E2>;
type S1 = nova_snark::spartan::ppsnark::RelaxedR1CSSNARK<E1, EE1>;
type S2 = nova_snark::spartan::ppsnark::RelaxedR1CSSNARK<E2, EE2>;

pub type G1 = <E1 as Engine>::GE;
pub type F1 = <E1 as Engine>::Scalar;
type Circuit = TimestampCircuit<G1>;
type CompSNARK = CompressedSNARK<E1, E2, Circuit, S1, S2>;
type CompVK = VerifierKey<E1, E2, Circuit, S1, S2>;

const DEFAULT_ITERS: usize = 1024;

/// Read VDF iteration count from VDF_ITERS env var, or use default.
fn configured_iters() -> usize {
    std::env::var("VDF_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_ITERS)
}

pub struct ProverState {
    pp: PublicParams<E1, E2, Circuit>,
    recursive_snark: Option<RecursiveSNARK<E1, E2, Circuit>>,
    pub step_count: usize,
    pub vdf_x: F1,
    pub vdf_y: F1,
    z0: Vec<F1>,
    pub genesis_timestamp: u64,
    pub iters: usize,
}

impl ProverState {
    /// Generate public parameters (always needed, ~7s at 1024 iters).
    fn generate_pp(iters: usize) -> PublicParams<E1, E2, Circuit> {
        info!(iters, "Generating public parameters");
        let start = Instant::now();
        let dummy = TimestampCircuit {
            seq: vec![
                VdfIteration {
                    x_i: F1::ZERO,
                    y_i: F1::ZERO,
                    x_i_plus_1: F1::ZERO,
                    y_i_plus_1: F1::ZERO,
                };
                iters
            ],
            merkle_root: F1::ZERO,
        };
        let pp = PublicParams::<E1, E2, Circuit>::setup(
            &dummy,
            &*S1::ck_floor(),
            &*S2::ck_floor(),
        )
        .expect("public parameter setup failed");
        info!(elapsed = ?start.elapsed(), "Public parameters ready");
        pp
    }

    /// Fresh start from genesis. Reads VDF_ITERS env var for iteration count.
    pub fn setup() -> Self {
        let iters = configured_iters();
        info!(iters, "VDF iterations per step");
        let pp = Self::generate_pp(iters);
        ProverState {
            pp,
            recursive_snark: None,
            step_count: 0,
            vdf_x: F1::ZERO,
            vdf_y: F1::ONE,
            z0: vec![F1::ZERO, F1::ONE],
            genesis_timestamp: now(),
            iters,
        }
    }

    /// Load from disk and replay the proof chain.
    ///
    /// Returns `Ok(None)` only when there are no saved steps. If saved data exists but
    /// can't be replayed exactly, returns an error: the caller must not start a new
    /// chain over it.
    pub fn recover(data: &DataDir) -> Result<Option<(Self, Vec<StepRecord>)>, String> {
        let records = data.load_step_records()?;
        let Some(state) = data.load_chain_state()? else {
            if records.is_empty() {
                return Ok(None);
            }
            return Err(format!(
                "found {} step records but no chain state",
                records.len()
            ));
        };

        if records.len() != state.step_count {
            return Err(format!(
                "step count mismatch: chain state says {}, found {} step records",
                state.step_count,
                records.len()
            ));
        }
        if records.is_empty() {
            return Ok(None);
        }

        let iters = state.iters_per_step;
        if iters == 0 {
            return Err("chain state has iters_per_step = 0".into());
        }
        info!(steps = records.len(), iters, "Rebuilding proof chain from disk");
        let start = Instant::now();

        let pp = Self::generate_pp(iters);
        let mut prover = ProverState {
            pp,
            recursive_snark: None,
            step_count: 0,
            vdf_x: F1::ZERO,
            vdf_y: F1::ONE,
            z0: vec![F1::ZERO, F1::ONE],
            genesis_timestamp: state.genesis_timestamp,
            iters,
        };

        for (i, rec) in records.iter().enumerate() {
            let root: [u8; 32] = hex::decode(&rec.merkle_root)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| format!("step {i}: invalid merkle root"))?;
            prover
                .prove_step(&root)
                .map_err(|e| format!("step {i}: replay failed: {e}"))?;
            if field_to_hex(&prover.vdf_x) != rec.vdf_x || field_to_hex(&prover.vdf_y) != rec.vdf_y
            {
                return Err(format!(
                    "step {i}: replayed VDF output doesn't match the saved record"
                ));
            }
        }
        if field_to_hex(&prover.vdf_x) != state.vdf_x_hex
            || field_to_hex(&prover.vdf_y) != state.vdf_y_hex
        {
            return Err("replayed VDF output doesn't match the saved chain state".into());
        }

        info!(
            steps = prover.step_count,
            elapsed = ?start.elapsed(),
            "Recovery complete"
        );

        Ok(Some((prover, records)))
    }

    /// Prove one step: advance VDF and commit a blob batch.
    pub fn prove_step(&mut self, merkle_root_bytes: &[u8; 32]) -> Result<(), String> {
        let start = Instant::now();

        let mr_field = bytes_to_field(merkle_root_bytes);

        let (_z0, iterations) =
            VdfIteration::<G1>::compute(self.iters, &self.vdf_x, &self.vdf_y, &mr_field);

        let circuit = TimestampCircuit {
            seq: iterations.clone(),
            merkle_root: mr_field,
        };

        let last = iterations.last().unwrap();
        let new_x = last.x_i_plus_1;
        let new_y = last.y_i_plus_1;

        if self.recursive_snark.is_none() {
            let snark = RecursiveSNARK::<E1, E2, Circuit>::new(&self.pp, &circuit, &self.z0)
                .map_err(|e| format!("init snark: {e:?}"))?;
            self.recursive_snark = Some(snark);
        }

        self.recursive_snark
            .as_mut()
            .unwrap()
            .prove_step(&self.pp, &circuit)
            .map_err(|e| format!("prove_step: {e:?}"))?;

        self.step_count += 1;
        self.vdf_x = new_x;
        self.vdf_y = new_y;

        info!(
            step = self.step_count,
            elapsed = ?start.elapsed(),
            iters = self.iters,
            "Step proved"
        );
        Ok(())
    }

    /// Verify the entire proof chain from genesis.
    pub fn verify(&self) -> Result<Vec<F1>, String> {
        let snark = self
            .recursive_snark
            .as_ref()
            .ok_or("no proof yet")?;
        snark
            .verify(&self.pp, self.step_count, &self.z0)
            .map_err(|e| format!("verify: {e:?}"))
    }

    /// Compress the recursive SNARK into a constant-size proof suitable for export.
    /// Returns (compressed_proof_bytes, verifier_key_bytes).
    pub fn compress(&self) -> Result<(Vec<u8>, Vec<u8>), String> {
        let snark = self
            .recursive_snark
            .as_ref()
            .ok_or("no proof yet")?;

        info!(steps = self.step_count, "Compressing proof");
        let start = Instant::now();

        let (pk, vk) = CompSNARK::setup(&self.pp)
            .map_err(|e| format!("compressed setup: {e:?}"))?;

        let compressed = CompSNARK::prove(&self.pp, &pk, snark)
            .map_err(|e| format!("compressed prove: {e:?}"))?;

        // Self-verify before exporting
        compressed
            .verify(&vk, self.step_count, &self.z0)
            .map_err(|e| format!("compressed verify: {e:?}"))?;

        info!(elapsed = ?start.elapsed(), "Proof compressed and verified");

        let proof_bytes = bincode::serialize(&compressed).map_err(|e| e.to_string())?;
        let vk_bytes = bincode::serialize(&vk).map_err(|e| e.to_string())?;

        Ok((proof_bytes, vk_bytes))
    }

    /// Snapshot current state for disk persistence.
    pub fn chain_state(&self) -> ChainState {
        ChainState {
            genesis_timestamp: self.genesis_timestamp,
            step_count: self.step_count,
            vdf_x_hex: field_to_hex(&self.vdf_x),
            vdf_y_hex: field_to_hex(&self.vdf_y),
            iters_per_step: self.iters,
        }
    }
}

/// Verify a compressed proof from its serialized bytes.
/// This is the standalone verification path — no ProverState needed.
pub fn verify_compressed(proof_bytes: &[u8], vk_bytes: &[u8], step_count: usize) -> Result<(), String> {
    let vk: CompVK = bincode::deserialize(vk_bytes).map_err(|e| format!("deserialize vk: {e}"))?;
    let compressed: CompSNARK =
        bincode::deserialize(proof_bytes).map_err(|e| format!("deserialize proof: {e}"))?;
    let z0 = vec![F1::ZERO, F1::ONE];
    compressed
        .verify(&vk, step_count, &z0)
        .map_err(|e| format!("verify: {e:?}"))?;
    Ok(())
}

/// Convert a 32-byte hash to a field element (uses lower 128 bits).
pub(crate) fn bytes_to_field(hash: &[u8; 32]) -> F1 {
    let lo = u128::from_le_bytes(hash[..16].try_into().unwrap());
    F1::from_u128(lo)
}

/// The VDF state every chain starts from, as hex (x, y).
pub fn genesis_output() -> (String, String) {
    (field_to_hex(&F1::ZERO), field_to_hex(&F1::ONE))
}

/// Encode a field element as hex (little-endian repr bytes).
pub fn field_to_hex(f: &F1) -> String {
    hex::encode(f.to_repr().as_ref())
}

/// Decode a hex string back to a field element (little-endian repr bytes).
pub fn hex_to_field(hex_str: &str) -> Result<F1, String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("decode hex: {e}"))?;
    let mut repr = <F1 as PrimeField>::Repr::default();
    let repr_ref = repr.as_mut();
    if bytes.len() != repr_ref.len() {
        return Err(format!(
            "field element: expected {} bytes, got {}",
            repr_ref.len(),
            bytes.len()
        ));
    }
    repr_ref.copy_from_slice(&bytes);
    Option::from(F1::from_repr(repr)).ok_or_else(|| "non-canonical field element".to_string())
}

/// Verify a single VDF step by re-executing the MinRoot computation.
/// This is the core anti-fraud check: given (prev_x, prev_y) and merkle_root,
/// re-compute `iters` VDF iterations and verify the output matches claimed (x, y).
///
/// Cost: ~O(iters) field exponentiations (~4ms at 1024 iters on modern hardware).
pub fn verify_vdf_step(
    prev_x_hex: &str,
    prev_y_hex: &str,
    merkle_root_hex: &str,
    iters: usize,
    claimed_x_hex: &str,
    claimed_y_hex: &str,
) -> Result<(), String> {
    if iters == 0 {
        return Err("iters_per_step must be > 0".into());
    }
    let prev_x = hex_to_field(prev_x_hex)?;
    let prev_y = hex_to_field(prev_y_hex)?;
    let claimed_x = hex_to_field(claimed_x_hex)?;
    let claimed_y = hex_to_field(claimed_y_hex)?;
    let root_bytes: [u8; 32] = hex::decode(merkle_root_hex)
        .map_err(|e| format!("decode merkle root: {e}"))?
        .try_into()
        .map_err(|_| "merkle root must be 32 bytes".to_string())?;
    let mr_field = bytes_to_field(&root_bytes);

    let (_, iterations) = VdfIteration::<G1>::compute(iters, &prev_x, &prev_y, &mr_field);
    let last = iterations.last().ok_or("empty iterations")?;

    if last.x_i_plus_1 != claimed_x || last.y_i_plus_1 != claimed_y {
        return Err(format!(
            "VDF output mismatch: computed ({},{}) != claimed ({},{})",
            field_to_hex(&last.x_i_plus_1),
            field_to_hex(&last.y_i_plus_1),
            claimed_x_hex,
            claimed_y_hex
        ));
    }
    Ok(())
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle;

    #[test]
    fn prove_and_verify_one_step() {
        let mut prover = ProverState::setup();
        let root = merkle::sha256(b"hello world");
        prover.prove_step(&root).expect("prove failed");
        assert_eq!(prover.step_count, 1);
        let z_out = prover.verify().expect("verify failed");
        assert_eq!(z_out.len(), 2);
    }

    #[test]
    fn compress_and_verify_standalone() {
        let mut prover = ProverState::setup();
        prover
            .prove_step(&merkle::sha256(b"compress test"))
            .expect("prove failed");
        let (proof_bytes, vk_bytes) = prover.compress().expect("compress failed");
        println!(
            "Compressed proof: {} bytes, VK: {} bytes",
            proof_bytes.len(),
            vk_bytes.len()
        );
        verify_compressed(&proof_bytes, &vk_bytes, 1).expect("standalone verify failed");
    }

    #[test]
    fn verify_vdf_step_accepts_valid() {
        let mut prover = ProverState::setup();
        let root = merkle::sha256(b"verify test");

        let prev_x = field_to_hex(&prover.vdf_x);
        let prev_y = field_to_hex(&prover.vdf_y);

        prover.prove_step(&root).expect("prove failed");

        let claimed_x = field_to_hex(&prover.vdf_x);
        let claimed_y = field_to_hex(&prover.vdf_y);

        verify_vdf_step(
            &prev_x,
            &prev_y,
            &hex::encode(root),
            prover.iters,
            &claimed_x,
            &claimed_y,
        )
        .expect("valid step should verify");
    }

    #[test]
    fn verify_vdf_step_rejects_wrong_output() {
        let mut prover = ProverState::setup();
        let root = merkle::sha256(b"reject test");

        let prev_x = field_to_hex(&prover.vdf_x);
        let prev_y = field_to_hex(&prover.vdf_y);

        prover.prove_step(&root).expect("prove failed");

        // Tamper with the claimed output
        let wrong_x = field_to_hex(&F1::from(999u64));
        let claimed_y = field_to_hex(&prover.vdf_y);

        let result = verify_vdf_step(
            &prev_x,
            &prev_y,
            &hex::encode(root),
            prover.iters,
            &wrong_x,
            &claimed_y,
        );
        assert!(result.is_err(), "tampered output should be rejected");
    }

    #[test]
    fn verify_vdf_step_rejects_wrong_merkle_root() {
        let mut prover = ProverState::setup();
        let root = merkle::sha256(b"root test");

        let prev_x = field_to_hex(&prover.vdf_x);
        let prev_y = field_to_hex(&prover.vdf_y);

        prover.prove_step(&root).expect("prove failed");

        let claimed_x = field_to_hex(&prover.vdf_x);
        let claimed_y = field_to_hex(&prover.vdf_y);

        // Use a different merkle root
        let wrong_root = hex::encode(merkle::sha256(b"wrong data"));

        let result = verify_vdf_step(
            &prev_x,
            &prev_y,
            &wrong_root,
            prover.iters,
            &claimed_x,
            &claimed_y,
        );
        assert!(result.is_err(), "wrong merkle root should be rejected");
    }

    #[test]
    fn hex_to_field_roundtrip() {
        let f = F1::from(42u64);
        let hex_str = field_to_hex(&f);
        let recovered = hex_to_field(&hex_str).expect("roundtrip failed");
        assert_eq!(f, recovered);
    }

    #[test]
    fn prove_and_verify_two_steps() {
        let mut prover = ProverState::setup();
        prover
            .prove_step(&merkle::sha256(b"batch1"))
            .expect("step 1");
        prover
            .prove_step(&merkle::sha256(b"batch2"))
            .expect("step 2");
        assert_eq!(prover.step_count, 2);
        prover.verify().expect("verify failed");
    }

    // -- Recovery --

    /// Prove `steps` steps, persisting each one the way the server does.
    fn saved_chain(steps: usize) -> (DataDir, Vec<StepRecord>) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "vdf-recover-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        let data = DataDir::open(dir.to_str().unwrap()).unwrap();
        let mut prover = ProverState::setup();
        let mut records = Vec::new();
        for i in 0..steps {
            let root = merkle::sha256(&[i as u8]);
            prover.prove_step(&root).expect("prove failed");
            let record = StepRecord {
                step_number: i,
                vdf_x: field_to_hex(&prover.vdf_x),
                vdf_y: field_to_hex(&prover.vdf_y),
                merkle_root: hex::encode(root),
                blobs: vec![],
                created_at: 0,
                da_chunk_root: None,
                da_total_chunks: None,
                da_data_chunks: None,
                da_original_len: None,
                kzg_commitment_hex: None,
                kzg_vk_hex: None,
                node_id: None,
            };
            data.save_step_atomic(&prover.chain_state(), &record, &[]).unwrap();
            records.push(record);
        }
        (data, records)
    }

    #[test]
    fn recover_empty_dir_is_a_new_chain() {
        let (data, _) = saved_chain(0);
        assert!(ProverState::recover(&data).unwrap().is_none());
    }

    #[test]
    fn recover_replays_saved_chain() {
        let (data, saved) = saved_chain(2);
        let (prover, records) = ProverState::recover(&data).unwrap().unwrap();
        assert_eq!(prover.step_count, 2);
        assert_eq!(records.len(), 2);
        assert_eq!(field_to_hex(&prover.vdf_x), saved[1].vdf_x);
        prover.verify().expect("recovered proof should verify");
    }

    #[test]
    fn recover_errors_on_step_count_mismatch() {
        let (data, _) = saved_chain(1);
        let mut state = data.load_chain_state().unwrap().unwrap();
        state.step_count = 2;
        data.save_chain_state(&state).unwrap();

        let err = ProverState::recover(&data).err().expect("must not look like a new chain");
        assert!(err.contains("step count mismatch"), "{err}");
    }

    #[test]
    fn recover_errors_when_replay_disagrees_with_saved_step() {
        let (data, mut records) = saved_chain(1);
        records[0].merkle_root = hex::encode(merkle::sha256(b"altered"));
        let state = data.load_chain_state().unwrap().unwrap();
        data.save_step_atomic(&state, &records[0], &[]).unwrap();

        let err = ProverState::recover(&data).err().expect("must not look like a new chain");
        assert!(err.contains("doesn't match"), "{err}");
    }
}
