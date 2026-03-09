use ark_bls12_381::{Bls12_381, Fr};
use ark_ff::{PrimeField, Zero};
use ark_poly::{
    univariate::DensePolynomial, DenseUVPolynomial, EvaluationDomain, Polynomial,
    Radix2EvaluationDomain,
};
use ark_poly_commit::kzg10::{
    Commitment, Powers, Proof as KzgProof, Randomness, UniversalParams, VerifierKey, KZG10,
};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_std::borrow::Cow;
use ark_std::rand::SeedableRng;
use tracing::info;

type UniPoly = DensePolynomial<Fr>;
type PCS = KZG10<Bls12_381, UniPoly>;

/// Maximum polynomial degree. Supports up to ~31KB data per step.
pub const MAX_DEGREE: usize = 1024;

/// Erasure expansion factor (2x = any half of chunks reconstructs data).
pub const EXPANSION: usize = 2;

/// KZG structured reference string from trusted setup.
pub struct KzgParams {
    params: UniversalParams<Bls12_381>,
}

/// Output of KZG-based erasure encoding.
pub struct KzgEncoded {
    /// Erasure-coded chunks (polynomial evaluations serialized as bytes).
    pub chunks: Vec<Vec<u8>>,
    /// KZG opening proof per chunk (serialized).
    pub kzg_proofs: Vec<Vec<u8>>,
    /// KZG polynomial commitment (serialized, ~48 bytes).
    pub commitment: Vec<u8>,
    /// Verifier key (serialized).
    pub vk: Vec<u8>,
    /// Evaluation points per chunk (serialized field elements).
    pub eval_points: Vec<Vec<u8>>,
    /// Number of data chunks (polynomial degree + 1).
    pub n_data: usize,
    /// Total chunks after erasure expansion.
    pub n_total: usize,
    /// Original data length in bytes.
    pub original_len: usize,
}

/// Extract Powers and VerifierKey from UniversalParams for a given degree.
/// Re-implements KZG10::trim which is pub(crate) in ark-poly-commit.
fn trim_params(
    pp: &UniversalParams<Bls12_381>,
    mut supported_degree: usize,
) -> Result<(Powers<Bls12_381>, VerifierKey<Bls12_381>), String> {
    if supported_degree == 1 {
        supported_degree += 1;
    }
    if supported_degree + 1 > pp.powers_of_g.len() {
        return Err(format!(
            "degree {} exceeds max {}",
            supported_degree,
            pp.powers_of_g.len() - 1
        ));
    }
    let powers_of_g = pp.powers_of_g[..=supported_degree].to_vec();
    let powers_of_gamma_g = (0..=supported_degree)
        .map(|i| pp.powers_of_gamma_g[&i])
        .collect();

    let powers = Powers {
        powers_of_g: Cow::Owned(powers_of_g),
        powers_of_gamma_g: Cow::Owned(powers_of_gamma_g),
    };
    let vk = VerifierKey {
        g: pp.powers_of_g[0],
        gamma_g: pp.powers_of_gamma_g[&0],
        h: pp.h,
        beta_h: pp.beta_h,
        prepared_h: pp.prepared_h.clone(),
        prepared_beta_h: pp.prepared_beta_h.clone(),
    };
    Ok((powers, vk))
}

/// Compute KZG opening proof for polynomial at a point.
/// Re-implements KZG10::open which is pub(crate) in ark-poly-commit.
fn open_proof(
    powers: &Powers<Bls12_381>,
    poly: &UniPoly,
    point: Fr,
    randomness: &Randomness<Fr, UniPoly>,
) -> Result<KzgProof<Bls12_381>, String> {
    // compute_witness_polynomial is public: w(x) = (p(x) - p(point)) / (x - point)
    let (witness_poly, _hiding_witness_poly) =
        PCS::compute_witness_polynomial(poly, point, randomness)
            .map_err(|e| format!("witness: {e:?}"))?;
    // Proof.w = commitment to witness polynomial (no hiding since randomness is empty)
    let (witness_comm, _) = PCS::commit(powers, &witness_poly, None, None)
        .map_err(|e| format!("commit witness: {e:?}"))?;
    Ok(KzgProof {
        w: witness_comm.0,
        random_v: None,
    })
}

impl KzgParams {
    /// Generate KZG parameters with a deterministic seed.
    ///
    /// # SECURITY WARNING
    ///
    /// This uses a KNOWN seed `[42u8; 32]`. The trapdoor (toxic waste) is public.
    /// Anyone can forge valid-looking KZG proofs. This is suitable ONLY for
    /// development/testing. Production deployment MUST use a Powers of Tau
    /// ceremony or switch to a transparent scheme (FRI/DARK).
    pub fn setup() -> Self {
        let start = std::time::Instant::now();
        tracing::warn!("==========================================================");
        tracing::warn!("KZG TRUSTED SETUP USING DETERMINISTIC SEED — NOT SECURE!");
        tracing::warn!("The trapdoor is known. KZG proofs can be forged.");
        tracing::warn!("DO NOT rely on KZG DA validity in production.");
        tracing::warn!("==========================================================");
        let mut rng = ark_std::rand::rngs::StdRng::from_seed([42u8; 32]);
        let params = PCS::setup(MAX_DEGREE, false, &mut rng).expect("KZG setup failed");
        info!(elapsed = ?start.elapsed(), max_degree = MAX_DEGREE, "KZG parameters ready (INSECURE SEED)");
        KzgParams { params }
    }

    /// Encode data: bytes -> field elements -> polynomial -> KZG commit + erasure evaluate.
    pub fn encode(&self, data: &[u8]) -> Result<KzgEncoded, String> {
        let mut elements = bytes_to_field_elements(data);
        let n_data = elements.len().next_power_of_two().max(2);
        if n_data > MAX_DEGREE + 1 {
            return Err(format!(
                "data too large: {} elements exceeds max {}",
                n_data,
                MAX_DEGREE + 1
            ));
        }
        elements.resize(n_data, Fr::zero());
        let n_total = n_data * EXPANSION;

        // Build polynomial: P(x) = d_0 + d_1*x + ... + d_{n-1}*x^{n-1}
        let poly = DensePolynomial::from_coefficients_vec(elements);

        let (powers, vk) = trim_params(&self.params, poly.degree())?;

        // Commit to polynomial
        let (commitment, randomness) =
            PCS::commit(&powers, &poly, None, None).map_err(|e| format!("commit: {e:?}"))?;

        // Evaluate at roots of unity for erasure coding
        let domain =
            Radix2EvaluationDomain::<Fr>::new(n_total).ok_or("failed to create FFT domain")?;
        let eval_points: Vec<Fr> = domain.elements().collect();
        let evaluations: Vec<Fr> = eval_points.iter().map(|x| poly.evaluate(x)).collect();

        // Generate all opening proofs
        let proofs: Vec<KzgProof<Bls12_381>> = eval_points
            .iter()
            .map(|point| open_proof(&powers, &poly, *point, &randomness).expect("open failed"))
            .collect();

        // Serialize
        let chunks = evaluations.iter().map(serialize_fr).collect();
        let kzg_proofs = proofs
            .iter()
            .map(|p| {
                let mut buf = Vec::new();
                p.serialize_compressed(&mut buf).expect("serialize proof");
                buf
            })
            .collect();

        let mut commitment_buf = Vec::new();
        commitment
            .serialize_compressed(&mut commitment_buf)
            .map_err(|e| format!("serialize commitment: {e:?}"))?;

        let mut vk_buf = Vec::new();
        vk.serialize_compressed(&mut vk_buf)
            .map_err(|e| format!("serialize vk: {e:?}"))?;

        let eval_pts = eval_points.iter().map(serialize_fr).collect();

        Ok(KzgEncoded {
            chunks,
            kzg_proofs,
            commitment: commitment_buf,
            vk: vk_buf,
            eval_points: eval_pts,
            n_data,
            n_total,
            original_len: data.len(),
        })
    }
}

/// Verify a single chunk's KZG opening proof.
pub fn verify_chunk(
    vk_bytes: &[u8],
    commitment_bytes: &[u8],
    chunk_bytes: &[u8],
    proof_bytes: &[u8],
    eval_point_bytes: &[u8],
) -> Result<bool, String> {
    let vk = VerifierKey::<Bls12_381>::deserialize_compressed(vk_bytes)
        .map_err(|e| format!("deser vk: {e:?}"))?;
    let commitment = Commitment::<Bls12_381>::deserialize_compressed(commitment_bytes)
        .map_err(|e| format!("deser commitment: {e:?}"))?;
    let proof = KzgProof::<Bls12_381>::deserialize_compressed(proof_bytes)
        .map_err(|e| format!("deser proof: {e:?}"))?;
    let point = deserialize_fr(eval_point_bytes);
    let value = deserialize_fr(chunk_bytes);

    PCS::check(&vk, &commitment, point, value, &proof).map_err(|e| format!("verify: {e:?}"))
}

// -- Serialization helpers --

fn bytes_to_field_elements(data: &[u8]) -> Vec<Fr> {
    if data.is_empty() {
        return vec![Fr::zero()];
    }
    // 31 bytes per element to stay within BLS12-381 scalar field modulus
    data.chunks(31)
        .map(|chunk| {
            let mut buf = [0u8; 32];
            buf[..chunk.len()].copy_from_slice(chunk);
            Fr::from_le_bytes_mod_order(&buf)
        })
        .collect()
}

fn serialize_fr(f: &Fr) -> Vec<u8> {
    let mut buf = Vec::new();
    f.serialize_compressed(&mut buf)
        .expect("serialize field element");
    buf
}

fn deserialize_fr(bytes: &[u8]) -> Fr {
    Fr::deserialize_compressed(bytes).expect("deserialize field element")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kzg_encode_and_verify_all_chunks() {
        let params = KzgParams::setup();
        let data =
            b"hello world, this is KZG erasure coding test data for the VDF timestamper system";
        let encoded = params.encode(data).expect("encode failed");

        println!(
            "KZG: {} bytes -> {} chunks ({} data + {} parity), commitment {} bytes",
            data.len(),
            encoded.n_total,
            encoded.n_data,
            encoded.n_total - encoded.n_data,
            encoded.commitment.len(),
        );

        // Verify every chunk
        for i in 0..encoded.n_total {
            let valid = verify_chunk(
                &encoded.vk,
                &encoded.commitment,
                &encoded.chunks[i],
                &encoded.kzg_proofs[i],
                &encoded.eval_points[i],
            )
            .expect("verify call failed");
            assert!(valid, "chunk {i} should verify");
        }
    }

    #[test]
    fn kzg_tampered_chunk_rejected() {
        let params = KzgParams::setup();
        let data = b"tamper detection test data for KZG polynomial commitment verification";
        let encoded = params.encode(data).expect("encode failed");

        // Tamper with a chunk
        let mut bad_chunk = encoded.chunks[0].clone();
        if bad_chunk[0] == 0 {
            bad_chunk[0] = 1;
        } else {
            bad_chunk[0] = 0;
        }

        let valid = verify_chunk(
            &encoded.vk,
            &encoded.commitment,
            &bad_chunk,
            &encoded.kzg_proofs[0],
            &encoded.eval_points[0],
        )
        .expect("verify call failed");
        assert!(!valid, "tampered chunk should fail verification");
    }
}
