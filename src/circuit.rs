use ff::Field;
use nova_snark::{
    frontend::{num::AllocatedNum, ConstraintSystem, SynthesisError},
    traits::{circuit::StepCircuit, Group},
};
use num_bigint::BigUint;

/// A single MinRoot VDF iteration.
#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct VdfIteration<G: Group> {
    pub x_i: G::Scalar,
    pub y_i: G::Scalar,
    pub x_i_plus_1: G::Scalar,
    pub y_i_plus_1: G::Scalar,
}

impl<G: Group> VdfIteration<G> {
    /// Compute `num_iters` MinRoot iterations starting from (x_0, y_0).
    ///
    /// Standard MinRoot: x_{i+1} = (x_i + y_i)^{1/5}, y_{i+1} = x_i
    /// Last iteration absorbs the blob commitment: y_final = x_{n-1} + merkle_root
    pub fn compute(
        num_iters: usize,
        x_0: &G::Scalar,
        y_0: &G::Scalar,
        merkle_root: &G::Scalar,
    ) -> (Vec<G::Scalar>, Vec<Self>) {
        let exp = fifth_root_exp::<G>();

        let mut res = Vec::with_capacity(num_iters);
        let mut x_i = *x_0;
        let mut y_i = *y_0;

        for i in 0..num_iters {
            let x_next = (x_i + y_i).pow_vartime(exp.to_u64_digits());

            if cfg!(debug_assertions) {
                let sq = x_next * x_next;
                let quad = sq * sq;
                let fifth = quad * x_next;
                debug_assert_eq!(fifth, x_i + y_i);
            }

            let y_next = if i == num_iters - 1 {
                x_i + *merkle_root
            } else {
                x_i
            };

            res.push(Self {
                x_i,
                y_i,
                x_i_plus_1: x_next,
                y_i_plus_1: y_next,
            });

            x_i = x_next;
            y_i = y_next;
        }

        (vec![*x_0, *y_0], res)
    }
}

/// Compute exponent for fifth-root in the scalar field: a^exp = a^{1/5}.
fn fifth_root_exp<G: Group>() -> BigUint {
    let p = G::group_params().2.to_biguint().unwrap();
    let two = BigUint::from(2u64);
    let three = BigUint::from(3u64);
    let five = BigUint::from(5u64);
    let five_inv = five.modpow(&(&p - &two), &p);
    (&five_inv * (&p - &three)) % &p
}

/// The timestamp circuit: MinRoot VDF with blob-commitment absorption.
///
/// Public IO (z vector, arity 2): [x, y]
///   - Each iteration: x_{i+1}^5 = x_i + y_i  (VDF delay)
///   - Standard iterations: y_{i+1} = x_i
///   - Last iteration: y_final = x_{n-1} + merkle_root  (absorb blob commitment)
#[derive(Clone, Debug)]
pub struct TimestampCircuit<G: Group> {
    pub seq: Vec<VdfIteration<G>>,
    pub merkle_root: G::Scalar,
}

impl<G: Group> StepCircuit<G::Scalar> for TimestampCircuit<G> {
    fn arity(&self) -> usize {
        2
    }

    fn synthesize<CS: ConstraintSystem<G::Scalar>>(
        &self,
        cs: &mut CS,
        z: &[AllocatedNum<G::Scalar>],
    ) -> Result<Vec<AllocatedNum<G::Scalar>>, SynthesisError> {
        if self.seq.is_empty() {
            return Ok(z.to_vec());
        }

        let mut x_i = z[0].clone();
        let mut y_i = z[1].clone();
        let last = self.seq.len() - 1;

        for (i, iter) in self.seq.iter().enumerate() {
            // Allocate x_{i+1} as witness
            let x_next =
                AllocatedNum::alloc(cs.namespace(|| format!("x_{i}")), || Ok(iter.x_i_plus_1))?;

            // Constrain x_next^5 = x_i + y_i
            let x2 = x_next.square(cs.namespace(|| format!("x2_{i}")))?;
            let x4 = x2.square(cs.namespace(|| format!("x4_{i}")))?;
            cs.enforce(
                || format!("minroot_{i}"),
                |lc| lc + x4.get_variable(),
                |lc| lc + x_next.get_variable(),
                |lc| lc + x_i.get_variable() + y_i.get_variable(),
            );

            if i == last {
                // Last iteration: absorb merkle root into y
                let mr = AllocatedNum::alloc(cs.namespace(|| "merkle_root"), || {
                    Ok(self.merkle_root)
                })?;
                let y_next = AllocatedNum::alloc(cs.namespace(|| "y_absorb"), || {
                    Ok(iter.y_i_plus_1)
                })?;
                cs.enforce(
                    || "absorb",
                    |lc| lc + y_next.get_variable(),
                    |lc| lc + CS::one(),
                    |lc| lc + x_i.get_variable() + mr.get_variable(),
                );
                y_i = y_next;
            } else {
                // Standard MinRoot: y_{i+1} = x_i (just move the reference)
                y_i = x_i;
            }

            x_i = x_next;
        }

        Ok(vec![x_i, y_i])
    }
}
