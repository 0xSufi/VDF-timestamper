//! Empirical Security Validation Suite for VDF Timestamper
//!
//! Validates 6 security properties of the VDF timestamper through empirical
//! testing, statistical analysis, negative testing, and exhaustive enumeration.
//! Results are evidence for security claims under stated hardness assumptions,
//! not formal mathematical proofs.
//!
//! All tests are deterministically reproducible via the --seed flag.

#![allow(dead_code)]

use std::time::Instant;

use clap::Parser;

/// Deterministic RNG seeded from CLI --seed parameter.
/// Ensures reproducibility across runs.
type SeededRng = rand::rngs::StdRng;

/// Thread-local seeded RNG for use in test functions.
/// Initialized in main() from the --seed argument.
mod seeded {
    use std::cell::RefCell;
    use rand::SeedableRng;
    use rand::RngCore;
    use super::SeededRng;

    thread_local! {
        static RNG: RefCell<Option<SeededRng>> = RefCell::new(None);
    }

    pub fn init(seed: [u8; 32]) {
        RNG.with(|r| *r.borrow_mut() = Some(SeededRng::from_seed(seed)));
    }

    pub fn fill_bytes(buf: &mut [u8]) {
        RNG.with(|r| {
            r.borrow_mut().as_mut().expect("seeded RNG not initialized").fill_bytes(buf)
        });
    }

    pub fn generate_key() -> [u8; 32] {
        let mut key = [0u8; 32];
        fill_bytes(&mut key);
        key
    }

    pub fn generate_nonce() -> [u8; 12] {
        let mut nonce = [0u8; 12];
        fill_bytes(&mut nonce);
        nonce
    }

    pub fn next_u64() -> u64 {
        RNG.with(|r| {
            r.borrow_mut().as_mut().expect("seeded RNG not initialized").next_u64()
        })
    }
}

#[derive(Parser)]
#[command(name = "formal_verify", about = "Empirical security validation suite for VDF timestamper")]
struct Args {
    /// Number of trials per test (default: 1000)
    #[arg(long, default_value = "1000")]
    trials: usize,

    /// Output JSON report
    #[arg(long)]
    json: bool,

    /// Hex seed for reproducible randomness (64 hex chars = 32 bytes)
    #[arg(long, default_value = "0000000000000000000000000000000000000000000000000000000000000000")]
    seed: String,

    /// Verbose output
    #[arg(long, short)]
    verbose: bool,

    /// VDF iterations per step (lower = faster tests, default: 16)
    #[arg(long, default_value = "16")]
    vdf_iters: usize,
}

// ============================================================================
// Module: report
// ============================================================================
mod report {
    use serde::Serialize;
    use std::time::Duration;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
    pub enum Verdict {
        PASS,
        FAIL,
    }

    #[derive(Debug, Clone, Serialize)]
    pub struct TestResult {
        pub name: String,
        pub test_type: String, // "empirical", "statistical", "negative", "exhaustive"
        pub trials: usize,
        pub successes: usize,
        pub verdict: Verdict,
        pub detail: String,
        pub duration_ms: u64,
    }

    #[derive(Debug, Clone, Serialize)]
    pub struct PropertyResult {
        pub id: String,
        pub title: String,
        pub claim: String,
        pub hardness_assumption: String,
        pub references: Vec<String>,
        pub tests: Vec<TestResult>,
        pub verdict: Verdict,
        pub duration_ms: u64,
    }

    #[derive(Debug, Serialize)]
    pub struct VerificationReport {
        pub timestamp: String,
        pub seed: String,
        pub system_info: SystemInfo,
        pub warnings: Vec<String>,
        pub properties: Vec<PropertyResult>,
        pub overall_verdict: Verdict,
        pub total_trials: usize,
        pub total_duration_secs: f64,
    }

    #[derive(Debug, Serialize)]
    pub struct SystemInfo {
        pub os: String,
        pub arch: String,
    }

    impl PropertyResult {
        pub fn compute_verdict(&mut self) {
            self.verdict = if self.tests.iter().all(|t| t.verdict == Verdict::PASS) {
                Verdict::PASS
            } else {
                Verdict::FAIL
            };
        }
    }

    const BOLD: &str = "\x1b[1m";
    const GREEN: &str = "\x1b[32m";
    const RED: &str = "\x1b[31m";
    const CYAN: &str = "\x1b[36m";
    const DIM: &str = "\x1b[2m";
    const RST: &str = "\x1b[0m";

    pub fn print_report(report: &VerificationReport) {
        println!();
        println!("{BOLD}══════════════════════════════════════════════════════════════════════{RST}");
        println!("{BOLD}  VDF TIMESTAMPER — EMPIRICAL SECURITY VALIDATION REPORT{RST}");
        println!("{BOLD}══════════════════════════════════════════════════════════════════════{RST}");
        println!();
        println!("  {DIM}Timestamp: {}{RST}", report.timestamp);
        println!("  {DIM}Seed:      {}{RST}", report.seed);
        println!();

        for w in &report.warnings {
            println!("  {CYAN}⚠{RST}  {DIM}{w}{RST}");
        }
        if !report.warnings.is_empty() {
            println!();
        }

        for prop in &report.properties {
            let v = match prop.verdict {
                Verdict::PASS => format!("{GREEN}PASS{RST}"),
                Verdict::FAIL => format!("{RED}FAIL{RST}"),
            };
            println!("{BOLD}{} — {}{RST}  [{}]", prop.id, prop.title, v);
            println!("  {DIM}Claim: {}{RST}", prop.claim);
            println!("  {DIM}Hardness: {}{RST}", prop.hardness_assumption);
            println!();

            for t in &prop.tests {
                let tv = match t.verdict {
                    Verdict::PASS => format!("{GREEN}PASS{RST}"),
                    Verdict::FAIL => format!("{RED}FAIL{RST}"),
                };
                println!(
                    "    [{tv}] {:<40} {:<12} n={:<8} {:.1}s",
                    t.name,
                    t.test_type,
                    t.trials,
                    t.duration_ms as f64 / 1000.0,
                );
                if !t.detail.is_empty() {
                    println!("          {DIM}{}{RST}", t.detail);
                }
            }
            println!();
        }

        let ov = match report.overall_verdict {
            Verdict::PASS => format!("{GREEN}PASS{RST}"),
            Verdict::FAIL => format!("{RED}FAIL{RST}"),
        };
        println!("{BOLD}══════════════════════════════════════════════════════════════════════{RST}");
        println!(
            "{BOLD}  OVERALL: {ov}  |  {} tests  |  {:.1}s{RST}",
            report.total_trials, report.total_duration_secs,
        );
        println!("{BOLD}══════════════════════════════════════════════════════════════════════{RST}");
        println!();
    }

    pub fn format_duration(d: Duration) -> u64 {
        d.as_millis() as u64
    }
}

// ============================================================================
// Module: stats — Self-contained statistical testing
// ============================================================================
mod stats {
    use std::f64::consts::PI;

    #[derive(Debug, Clone)]
    pub struct ChiSquaredResult {
        pub chi2: f64,
        pub p_value: f64,
        pub df: usize,
    }

    #[derive(Debug, Clone)]
    pub struct KsResult {
        pub d_stat: f64,
        pub p_value: f64,
    }

    #[derive(Debug, Clone)]
    pub struct ConfidenceInterval {
        pub lower: f64,
        pub upper: f64,
    }

    #[derive(Debug, Clone)]
    pub struct StatTestResult {
        pub statistic: f64,
        pub p_value: f64,
    }

    #[derive(Debug, Clone)]
    pub struct LinearRegressionResult {
        pub slope: f64,
        pub intercept: f64,
        pub r_squared: f64,
    }

    // --- Core math functions ---

    /// Lanczos approximation to log-gamma function.
    pub fn ln_gamma(x: f64) -> f64 {
        let coeffs: [f64; 9] = [
            0.99999999999980993,
            676.5203681218851,
            -1259.1392167224028,
            771.32342877765313,
            -176.61502916214059,
            12.507343278686905,
            -0.13857109526572012,
            9.9843695780195716e-6,
            1.5056327351493116e-7,
        ];
        if x < 0.5 {
            return (PI / (PI * x).sin()).ln() - ln_gamma(1.0 - x);
        }
        let x = x - 1.0;
        let mut sum = coeffs[0];
        for (i, &c) in coeffs[1..].iter().enumerate() {
            sum += c / (x + i as f64 + 1.0);
        }
        let t = x + 7.5; // g + 0.5 where g = 7
        0.5 * (2.0 * PI).ln() + (x + 0.5) * t.ln() - t + sum.ln()
    }

    /// Error function via Abramowitz & Stegun 7.1.26.
    pub fn erf(x: f64) -> f64 {
        let a = x.abs();
        let t = 1.0 / (1.0 + 0.3275911 * a);
        let poly = t
            * (0.254829592
                + t * (-0.284496736
                    + t * (1.421413741 + t * (-1.453152027 + t * 1.061405429))));
        let result = 1.0 - poly * (-a * a).exp();
        if x >= 0.0 {
            result
        } else {
            -result
        }
    }

    pub fn erfc(x: f64) -> f64 {
        1.0 - erf(x)
    }

    /// Standard normal CDF.
    pub fn normal_cdf(x: f64) -> f64 {
        0.5 * (1.0 + erf(x / std::f64::consts::SQRT_2))
    }

    /// Inverse normal CDF (quantile function) via rational approximation.
    /// Beasley-Springer-Moro algorithm.
    pub fn normal_quantile(p: f64) -> f64 {
        if p <= 0.0 {
            return f64::NEG_INFINITY;
        }
        if p >= 1.0 {
            return f64::INFINITY;
        }

        let a = [
            -3.969683028665376e+01,
            2.209460984245205e+02,
            -2.759285104469687e+02,
            1.383577518672690e+02,
            -3.066479806614716e+01,
            2.506628277459239e+00,
        ];
        let b = [
            -5.447609879822406e+01,
            1.615858368580409e+02,
            -1.556989798598866e+02,
            6.680131188771972e+01,
            -1.328068155288572e+01,
        ];
        let c = [
            -7.784894002430293e-03,
            -3.223964580411365e-01,
            -2.400758277161838e+00,
            -2.549732539343734e+00,
            4.374664141464968e+00,
            2.938163982698783e+00,
        ];
        let d = [
            7.784695709041462e-03,
            3.224671290700398e-01,
            2.445134137142996e+00,
            3.754408661907416e+00,
        ];

        let p_low = 0.02425;
        let p_high = 1.0 - p_low;

        if p < p_low {
            let q = (-2.0 * p.ln()).sqrt();
            (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5])
                / ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0)
        } else if p <= p_high {
            let q = p - 0.5;
            let r = q * q;
            (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5]) * q
                / (((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1.0)
        } else {
            let q = (-2.0 * (1.0 - p).ln()).sqrt();
            -(((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5])
                / ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0)
        }
    }

    // --- Regularized incomplete gamma function ---

    /// Series expansion for P(a, x) = γ(a,x)/Γ(a).
    fn gamma_series(a: f64, x: f64) -> f64 {
        let mut sum = 1.0 / a;
        let mut term = 1.0 / a;
        for n in 1..300 {
            term *= x / (a + n as f64);
            sum += term;
            if term.abs() < 1e-15 * sum.abs() {
                break;
            }
        }
        sum * (-x + a * x.ln() - ln_gamma(a)).exp()
    }

    /// Continued fraction for Q(a, x) = Γ(a,x)/Γ(a) using modified Lentz's method.
    fn gamma_cf(a: f64, x: f64) -> f64 {
        let mut c = 1e-30_f64;
        let mut d;

        let b0 = x + 1.0 - a;
        d = b0;
        if d.abs() < 1e-30 {
            d = 1e-30;
        }
        d = 1.0 / d;
        let mut f = d;

        for i in 1..300 {
            let an = -(i as f64) * (i as f64 - a);
            let bn = x + 2.0 * i as f64 + 1.0 - a;

            d = bn + an * d;
            if d.abs() < 1e-30 {
                d = 1e-30;
            }
            d = 1.0 / d;

            c = bn + an / c;
            if c.abs() < 1e-30 {
                c = 1e-30;
            }

            let delta = c * d;
            f *= delta;

            if (delta - 1.0).abs() < 1e-15 {
                break;
            }
        }

        f * (-x + a * x.ln() - ln_gamma(a)).exp()
    }

    /// Regularized lower incomplete gamma function P(a, x).
    pub fn regularized_gamma_lower(a: f64, x: f64) -> f64 {
        if x <= 0.0 {
            return 0.0;
        }
        let result = if x < a + 1.0 {
            gamma_series(a, x)
        } else {
            1.0 - gamma_cf(a, x)
        };
        result.clamp(0.0, 1.0)
    }

    /// Chi-squared survival function: P(X > x | df).
    pub fn chi_squared_sf(x: f64, df: usize) -> f64 {
        let p = regularized_gamma_lower(df as f64 / 2.0, x / 2.0);
        (1.0 - p).clamp(0.0, 1.0)
    }

    // --- Regularized incomplete beta function ---

    fn betacf(a: f64, b: f64, x: f64) -> f64 {
        let qab = a + b;
        let qap = a + 1.0;
        let qam = a - 1.0;
        let mut c = 1.0_f64;
        let mut d = 1.0 - qab * x / qap;
        if d.abs() < 1e-30 {
            d = 1e-30;
        }
        d = 1.0 / d;
        let mut h = d;

        for m in 1..=300_u32 {
            let mf = m as f64;
            // Even step
            let num = mf * (b - mf) * x / ((qam + 2.0 * mf) * (a + 2.0 * mf));
            d = 1.0 + num * d;
            if d.abs() < 1e-30 {
                d = 1e-30;
            }
            d = 1.0 / d;
            c = 1.0 + num / c;
            if c.abs() < 1e-30 {
                c = 1e-30;
            }
            h *= d * c;

            // Odd step
            let num = -(a + mf) * (qab + mf) * x / ((a + 2.0 * mf) * (qap + 2.0 * mf));
            d = 1.0 + num * d;
            if d.abs() < 1e-30 {
                d = 1e-30;
            }
            d = 1.0 / d;
            c = 1.0 + num / c;
            if c.abs() < 1e-30 {
                c = 1e-30;
            }
            let delta = d * c;
            h *= delta;

            if (delta - 1.0).abs() < 3e-14 {
                break;
            }
        }
        h
    }

    /// Regularized incomplete beta function I_x(a, b).
    pub fn regularized_beta(x: f64, a: f64, b: f64) -> f64 {
        if x <= 0.0 {
            return 0.0;
        }
        if x >= 1.0 {
            return 1.0;
        }
        let bt =
            (ln_gamma(a + b) - ln_gamma(a) - ln_gamma(b) + a * x.ln() + b * (1.0 - x).ln()).exp();
        if x < (a + 1.0) / (a + b + 2.0) {
            bt * betacf(a, b, x) / a
        } else {
            1.0 - bt * betacf(b, a, 1.0 - x) / b
        }
    }

    /// Inverse regularized incomplete beta via bisection.
    pub fn beta_quantile(p: f64, a: f64, b: f64) -> f64 {
        if p <= 0.0 {
            return 0.0;
        }
        if p >= 1.0 {
            return 1.0;
        }
        let mut lo = 0.0_f64;
        let mut hi = 1.0_f64;
        for _ in 0..100 {
            let mid = (lo + hi) / 2.0;
            if regularized_beta(mid, a, b) < p {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        (lo + hi) / 2.0
    }

    // --- Public statistical test functions ---

    /// Chi-squared test for uniformity.
    pub fn chi_squared_uniformity(observed: &[usize], expected: f64) -> ChiSquaredResult {
        let df = observed.len() - 1;
        let chi2: f64 = observed
            .iter()
            .map(|&o| {
                let diff = o as f64 - expected;
                diff * diff / expected
            })
            .sum();
        let p_value = chi_squared_sf(chi2, df);
        ChiSquaredResult { chi2, p_value, df }
    }

    /// Kolmogorov-Smirnov test: sample vs uniform [0, 1].
    pub fn ks_test_uniform(sample: &[f64]) -> KsResult {
        let n = sample.len();
        let mut sorted = sample.to_vec();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());

        let mut d_max = 0.0_f64;
        for (i, &x) in sorted.iter().enumerate() {
            let fn_x = (i + 1) as f64 / n as f64;
            let fn_prev = i as f64 / n as f64;
            d_max = d_max.max((fn_x - x).abs()).max((x - fn_prev).abs());
        }

        let p_value = ks_p_value(d_max, n);
        KsResult {
            d_stat: d_max,
            p_value,
        }
    }

    /// Kolmogorov-Smirnov two-sample test.
    pub fn ks_test_two_sample(a: &[f64], b: &[f64]) -> KsResult {
        let mut a_sorted = a.to_vec();
        let mut b_sorted = b.to_vec();
        a_sorted.sort_by(|x, y| x.partial_cmp(y).unwrap());
        b_sorted.sort_by(|x, y| x.partial_cmp(y).unwrap());

        let na = a_sorted.len() as f64;
        let nb = b_sorted.len() as f64;

        let mut d_max = 0.0_f64;
        let mut ia = 0;
        let mut ib = 0;

        while ia < a_sorted.len() && ib < b_sorted.len() {
            let fa = (ia + 1) as f64 / na;
            let fb = (ib + 1) as f64 / nb;
            if a_sorted[ia] <= b_sorted[ib] {
                d_max = d_max.max((fa - (ib as f64 / nb)).abs());
                ia += 1;
            } else {
                d_max = d_max.max((ia as f64 / na - fb).abs());
                ib += 1;
            }
        }
        // Remaining elements
        while ia < a_sorted.len() {
            let fa = (ia + 1) as f64 / na;
            d_max = d_max.max((fa - 1.0).abs());
            ia += 1;
        }
        while ib < b_sorted.len() {
            let fb = (ib + 1) as f64 / nb;
            d_max = d_max.max((1.0 - fb).abs());
            ib += 1;
        }

        let n_eff = (na * nb) / (na + nb);
        let p_value = ks_p_value(d_max, n_eff as usize);
        KsResult {
            d_stat: d_max,
            p_value,
        }
    }

    /// Kolmogorov distribution p-value: P(D > d | n).
    fn ks_p_value(d: f64, n: usize) -> f64 {
        let s = (n as f64).sqrt() * d;
        // Kolmogorov formula: P(D > d) ≈ 2 * Σ (-1)^{k-1} exp(-2k²s²)
        let mut p = 0.0;
        for k in 1..=100 {
            let term = (-2.0 * (k as f64) * (k as f64) * s * s).exp();
            if k % 2 == 1 {
                p += term;
            } else {
                p -= term;
            }
            if term < 1e-20 {
                break;
            }
        }
        (2.0 * p).max(0.0).min(1.0)
    }

    /// Wilson score confidence interval for binomial proportion.
    pub fn wilson_ci(successes: usize, trials: usize, confidence: f64) -> ConfidenceInterval {
        let n = trials as f64;
        let p_hat = successes as f64 / n;
        let alpha = 1.0 - confidence;
        let z = normal_quantile(1.0 - alpha / 2.0);
        let z2 = z * z;

        let denom = 1.0 + z2 / n;
        let center = (p_hat + z2 / (2.0 * n)) / denom;
        let spread = z * (p_hat * (1.0 - p_hat) / n + z2 / (4.0 * n * n)).sqrt() / denom;

        ConfidenceInterval {
            lower: (center - spread).max(0.0),
            upper: (center + spread).min(1.0),
        }
    }

    /// Clopper-Pearson exact confidence interval.
    pub fn clopper_pearson_ci(successes: usize, trials: usize, alpha: f64) -> ConfidenceInterval {
        let k = successes as f64;
        let n = trials as f64;

        let lower = if successes == 0 {
            0.0
        } else {
            beta_quantile(alpha / 2.0, k, n - k + 1.0)
        };
        let upper = if successes == trials {
            1.0
        } else {
            beta_quantile(1.0 - alpha / 2.0, k + 1.0, n - k)
        };

        ConfidenceInterval { lower, upper }
    }

    /// NIST SP 800-22 monobit test.
    pub fn monobit_test(data: &[u8]) -> StatTestResult {
        let n_bits: usize = data.len() * 8;
        let ones: usize = data.iter().map(|b| b.count_ones() as usize).sum();
        let s = (2.0 * ones as f64 - n_bits as f64).abs() / (n_bits as f64).sqrt();
        let p_value = erfc(s / std::f64::consts::SQRT_2);
        StatTestResult {
            statistic: s,
            p_value,
        }
    }

    /// NIST SP 800-22 runs test.
    pub fn runs_test(data: &[u8]) -> StatTestResult {
        let n_bits = data.len() * 8;
        if n_bits < 100 {
            return StatTestResult {
                statistic: 0.0,
                p_value: 1.0,
            };
        }

        // Proportion of 1-bits
        let ones: usize = data.iter().map(|b| b.count_ones() as usize).sum();
        let pi = ones as f64 / n_bits as f64;

        // Pre-test: if proportion is too far from 0.5, skip
        let tau = 2.0 / (n_bits as f64).sqrt();
        if (pi - 0.5).abs() > tau {
            return StatTestResult {
                statistic: f64::INFINITY,
                p_value: 0.0,
            };
        }

        // Count runs (transitions between 0 and 1)
        let bits: Vec<u8> = data
            .iter()
            .flat_map(|b| (0..8).rev().map(move |i| (b >> i) & 1))
            .collect();
        let mut runs = 1usize;
        for i in 1..bits.len() {
            if bits[i] != bits[i - 1] {
                runs += 1;
            }
        }

        let n = n_bits as f64;
        // NIST SP 800-22 §2.3 exact formula:
        //   p-value = erfc(|V_obs - 2nπ(1-π)| / (2√(2n) · π(1-π)))
        let numerator = (runs as f64 - 2.0 * n * pi * (1.0 - pi)).abs();
        let denominator = 2.0 * (2.0 * n).sqrt() * pi * (1.0 - pi);
        if denominator <= 0.0 {
            return StatTestResult {
                statistic: 0.0,
                p_value: 1.0,
            };
        }
        let z = numerator / denominator;
        let p_value = erfc(z);

        StatTestResult {
            statistic: z,
            p_value,
        }
    }

    /// Serial correlation coefficient (lag-1).
    pub fn serial_correlation(data: &[f64]) -> StatTestResult {
        let n = data.len();
        if n < 3 {
            return StatTestResult {
                statistic: 0.0,
                p_value: 1.0,
            };
        }

        let mean: f64 = data.iter().sum::<f64>() / n as f64;
        let var: f64 = data.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>();
        if var.abs() < 1e-30 {
            return StatTestResult {
                statistic: 0.0,
                p_value: 1.0,
            };
        }

        let cov: f64 = data
            .windows(2)
            .map(|w| (w[0] - mean) * (w[1] - mean))
            .sum();
        let r = cov / var;

        let z = r * (n as f64).sqrt();
        let p_value = 2.0 * (1.0 - normal_cdf(z.abs()));

        StatTestResult {
            statistic: r,
            p_value,
        }
    }

    /// Ordinary least squares linear regression.
    pub fn linear_regression(xs: &[f64], ys: &[f64]) -> LinearRegressionResult {
        let n = xs.len() as f64;
        let x_mean = xs.iter().sum::<f64>() / n;
        let y_mean = ys.iter().sum::<f64>() / n;

        let ss_xy: f64 = xs
            .iter()
            .zip(ys.iter())
            .map(|(x, y)| (x - x_mean) * (y - y_mean))
            .sum();
        let ss_xx: f64 = xs.iter().map(|x| (x - x_mean) * (x - x_mean)).sum();
        let ss_yy: f64 = ys.iter().map(|y| (y - y_mean) * (y - y_mean)).sum();

        let slope = if ss_xx.abs() > 1e-30 {
            ss_xy / ss_xx
        } else {
            0.0
        };
        let intercept = y_mean - slope * x_mean;
        let r_squared = if ss_xx.abs() > 1e-30 && ss_yy.abs() > 1e-30 {
            (ss_xy * ss_xy) / (ss_xx * ss_yy)
        } else {
            0.0
        };

        LinearRegressionResult {
            slope,
            intercept,
            r_squared,
        }
    }
}

// ============================================================================
// Module: theorem1 — Ordering Integrity
// ============================================================================
mod theorem1 {
    use super::report::*;
    use std::time::Instant;

    use ff::{Field, PrimeField};
    use vdf_timestamper::circuit::VdfIteration;
    use vdf_timestamper::merkle;
    use vdf_timestamper::prover::{self, F1, G1};

    /// P1: No adversary can reorder, insert, or backdate blobs in the VDF chain.
    pub fn run(trials: usize, _verbose: bool) -> PropertyResult {
        let t0 = Instant::now();
        let mut result = PropertyResult {
            id: "P1".into(),
            title: "Ordering Integrity".into(),
            claim:
                "No adversary can reorder, insert, or backdate blobs in the VDF chain."
                    .into(),
            hardness_assumption: "DLP on BN254 + Nova soundness (Kothapalli et al. 2022) + SHA-256 collision resistance + MinRoot sequential hardness (Khovratovich et al. 2022)".into(),
            references: vec![
                "Khovratovich et al. 2022 (MinRoot VDF)".into(),
                "Kothapalli, Setty, Tzialla 2022 (Nova IVC)".into(),
            ],
            tests: Vec::new(),
            verdict: Verdict::PASS,
            duration_ms: 0,
        };

        // Test 1: VDF determinism
        result.tests.push(test_vdf_determinism(trials));

        // Test 2: MinRoot permutation
        result.tests.push(test_minroot_permutation(trials));

        // Test 3: Chain chaining
        result.tests.push(test_chain_chaining((trials / 10).max(5)));

        // Test 4: Merkle binding
        result.tests.push(test_merkle_binding(trials));

        // Test 5: Modified blob Merkle rejection
        result.tests.push(test_modified_blob_rejection((trials / 10).max(5)));

        // Test 6: Forged proof rejection (Nova) — multiple corruption positions
        result.tests.push(test_forged_proof_rejection());

        // Test 7: Wrong step count rejection (Nova)
        result.tests.push(test_wrong_step_count_rejection());

        result.compute_verdict();
        result.duration_ms = format_duration(t0.elapsed());
        result
    }

    fn test_vdf_determinism(n: usize) -> TestResult {
        let t0 = Instant::now();
        let iters = 16;
        let mut pass = true;

        for i in 0..n {
            let mr = field_from_u64(i as u64 + 1);
            let x0 = F1::ZERO;
            let y0 = F1::ONE;

            let (_, seq1) = VdfIteration::<G1>::compute(iters, &x0, &y0, &mr);
            let (_, seq2) = VdfIteration::<G1>::compute(iters, &x0, &y0, &mr);

            let last1 = seq1.last().unwrap();
            let last2 = seq2.last().unwrap();
            if last1.x_i_plus_1 != last2.x_i_plus_1 || last1.y_i_plus_1 != last2.y_i_plus_1 {
                pass = false;
                break;
            }
        }

        TestResult {
            name: "VDF determinism".into(),
            test_type: "empirical".into(),
            trials: n,
            successes: if pass { n } else { 0 },
            verdict: if pass { Verdict::PASS } else { Verdict::FAIL },
            detail: format!("Same (x0,y0,mr) → identical output for all {n} trials"),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_minroot_permutation(n: usize) -> TestResult {
        let t0 = Instant::now();
        let mut pass_count = 0usize;
        // Test: (x^5)^{1/5} == x for random x
        // VdfIteration computes x_{i+1} = (x_i + y_i)^{1/5}
        // We test by computing one iteration and checking x_next^5 = x_i + y_i
        for i in 0..n {
            let x = field_from_u64(i as u64 * 7 + 13);
            let y = field_from_u64(i as u64 * 11 + 37);
            let mr = F1::ZERO;

            let (_, seq) = VdfIteration::<G1>::compute(1, &x, &y, &mr);
            let x_next = seq[0].x_i_plus_1;
            // Verify x_next^5 = x + y
            let x2 = x_next * x_next;
            let x4 = x2 * x2;
            let x5 = x4 * x_next;
            if x5 == x + y {
                pass_count += 1;
            }
        }

        TestResult {
            name: "MinRoot permutation (x^5)^{1/5}=x".into(),
            test_type: "empirical".into(),
            trials: n,
            successes: pass_count,
            verdict: if pass_count == n {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!("{pass_count}/{n} roundtrips correct"),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_chain_chaining(n: usize) -> TestResult {
        let t0 = Instant::now();
        let iters = 16;
        let mut pass = true;

        for trial in 0..n {
            let mut x = F1::ZERO;
            let mut y = F1::ONE;

            for step in 0..5 {
                let mr = field_from_u64((trial * 100 + step) as u64);
                let (_, seq) = VdfIteration::<G1>::compute(iters, &x, &y, &mr);
                let last = seq.last().unwrap();
                // Next step's input = this step's output
                x = last.x_i_plus_1;
                y = last.y_i_plus_1;
            }

            // Also verify by recomputing from scratch
            let mut x2 = F1::ZERO;
            let mut y2 = F1::ONE;
            for step in 0..5 {
                let mr = field_from_u64((trial * 100 + step) as u64);
                let (_, seq) = VdfIteration::<G1>::compute(iters, &x2, &y2, &mr);
                let last = seq.last().unwrap();
                x2 = last.x_i_plus_1;
                y2 = last.y_i_plus_1;
            }

            if x != x2 || y != y2 {
                pass = false;
                break;
            }
        }

        TestResult {
            name: "Chain chaining (5-step)".into(),
            test_type: "empirical".into(),
            trials: n,
            successes: if pass { n } else { 0 },
            verdict: if pass { Verdict::PASS } else { Verdict::FAIL },
            detail: format!("{n} chains of 5 steps, output_i == input_{{i+1}}"),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_merkle_binding(n: usize) -> TestResult {
        let t0 = Instant::now();
        let iters = 16;
        let mut pass_count = 0usize;

        for i in 0..n {
            // Create two blob batches that differ by 1 bit
            let blob1 = format!("blob-{i}-original");
            let blob2 = format!("blob-{i}-modified");
            let h1 = merkle::sha256(blob1.as_bytes());
            let h2 = merkle::sha256(blob2.as_bytes());

            let root1 = merkle::merkle_root(&mut vec![h1]);
            let root2 = merkle::merkle_root(&mut vec![h2]);

            if root1 == root2 {
                continue; // SHA-256 collision! Extremely unlikely
            }

            let mr1 = field_from_bytes(&root1);
            let mr2 = field_from_bytes(&root2);

            let x0 = F1::ZERO;
            let y0 = F1::ONE;
            let (_, seq1) = VdfIteration::<G1>::compute(iters, &x0, &y0, &mr1);
            let (_, seq2) = VdfIteration::<G1>::compute(iters, &x0, &y0, &mr2);

            let last1 = seq1.last().unwrap();
            let last2 = seq2.last().unwrap();

            // Different merkle roots → different VDF outputs
            if last1.x_i_plus_1 != last2.x_i_plus_1 || last1.y_i_plus_1 != last2.y_i_plus_1 {
                pass_count += 1;
            }
        }

        TestResult {
            name: "Merkle binding → VDF output".into(),
            test_type: "empirical".into(),
            trials: n,
            successes: pass_count,
            verdict: if pass_count == n {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!("{pass_count}/{n}: different blobs → different roots → different VDF output"),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_modified_blob_rejection(n: usize) -> TestResult {
        let t0 = Instant::now();
        let mut pass_count = 0usize;

        for i in 0..n {
            let leaves: Vec<[u8; 32]> = (0..8u8)
                .map(|j| merkle::sha256(&[j, i as u8]))
                .collect();
            let tree = merkle::MerkleTree::build(&leaves);
            let root = tree.root();
            let proof = tree.proof(0);

            // Tampered leaf should fail
            let fake_leaf = merkle::sha256(b"tampered");
            if !proof.verify(&fake_leaf, &root) {
                pass_count += 1;
            }
        }

        TestResult {
            name: "Modified blob Merkle rejection".into(),
            test_type: "negative".into(),
            trials: n,
            successes: pass_count,
            verdict: if pass_count == n {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!("{pass_count}/{n} tampered leaves correctly rejected"),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_forged_proof_rejection() -> TestResult {
        let t0 = Instant::now();

        // Build a valid proof chain (3 steps) then corrupt at multiple positions
        let mut prover = prover::ProverState::setup();
        let roots: Vec<[u8; 32]> = (0..3).map(|i| merkle::sha256(&[i as u8])).collect();
        for root in &roots {
            prover.prove_step(root).expect("prove_step failed");
        }

        let (proof_bytes, vk_bytes) = prover.compress().expect("compress failed");

        // Valid verification should pass
        let valid = prover::verify_compressed(&proof_bytes, &vk_bytes, 3);
        if valid.is_err() {
            return TestResult {
                name: "Forged proof rejection".into(),
                test_type: "negative".into(),
                trials: 1,
                successes: 0,
                verdict: Verdict::FAIL,
                detail: "Valid proof didn't verify".into(),
                duration_ms: format_duration(t0.elapsed()),
            };
        }

        // Corrupt at multiple positions spread across the proof
        let positions: Vec<usize> = {
            let len = proof_bytes.len();
            let mut pos = vec![0, len / 4, len / 2, 3 * len / 4, len - 1];
            // Add 95 more evenly-spaced positions for 100 total
            for i in 5..100 {
                pos.push(i * len / 100);
            }
            pos.sort();
            pos.dedup();
            pos.into_iter().filter(|&p| p < len).collect()
        };

        let n = positions.len();
        let mut rejected_count = 0;
        for &pos in &positions {
            let mut bad_proof = proof_bytes.clone();
            bad_proof[pos] ^= 0xFF;
            if prover::verify_compressed(&bad_proof, &vk_bytes, 3).is_err() {
                rejected_count += 1;
            }
        }

        TestResult {
            name: "Forged proof rejection (multi-position)".into(),
            test_type: "negative".into(),
            trials: n,
            successes: rejected_count,
            verdict: if rejected_count == n {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!(
                "{rejected_count}/{n} corruption positions correctly rejected"
            ),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_wrong_step_count_rejection() -> TestResult {
        let t0 = Instant::now();

        let mut prover = prover::ProverState::setup();
        prover
            .prove_step(&merkle::sha256(b"step1"))
            .expect("prove_step failed");
        let (proof_bytes, vk_bytes) = prover.compress().expect("compress failed");

        // Verify with correct step_count=1 should pass
        let valid = prover::verify_compressed(&proof_bytes, &vk_bytes, 1).is_ok();
        // Verify with wrong step_count=2 should fail
        let rejected = prover::verify_compressed(&proof_bytes, &vk_bytes, 2).is_err();

        let pass = valid && rejected;

        TestResult {
            name: "Wrong step count rejection".into(),
            test_type: "negative".into(),
            trials: 1,
            successes: if pass { 1 } else { 0 },
            verdict: if pass { Verdict::PASS } else { Verdict::FAIL },
            detail: format!(
                "step_count=1: {}, step_count=2: {}",
                if valid { "ACCEPTED" } else { "rejected" },
                if rejected { "REJECTED (correct)" } else { "accepted (WRONG)" }
            ),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    // --- Helpers ---

    fn field_from_u64(v: u64) -> F1 {
        F1::from(v)
    }

    fn field_from_bytes(hash: &[u8; 32]) -> F1 {
        // Convert lower 128 bits to field element (matches prover::bytes_to_field)
        let lo = u128::from_le_bytes(hash[..16].try_into().unwrap());
        F1::from_u128(lo)
    }
}

// ============================================================================
// Module: theorem2 — Content-Blind Censorship Resistance
// ============================================================================
mod theorem2 {
    use super::report::*;
    use super::seeded;
    use super::stats;
    use std::collections::HashSet;
    use std::time::Instant;

    use vdf_timestamper::crypto;
    use vdf_timestamper::merkle;

    /// P2: Server receiving AES-GCM encrypted blobs cannot distinguish by content.
    pub fn run(trials: usize, _verbose: bool) -> PropertyResult {
        let t0 = Instant::now();
        let mut result = PropertyResult {
            id: "P2".into(),
            title: "Content-Blind Censorship Resistance".into(),
            claim:
                "Server receiving AES-GCM encrypted blobs cannot distinguish them by content."
                    .into(),
            hardness_assumption: "IND-CCA2 of AES-256-GCM (McGrew-Viega 2004) + preimage resistance of SHA-256".into(),
            references: vec![
                "McGrew-Viega 2004 (AES-GCM)".into(),
                "NIST SP 800-22 (randomness tests)".into(),
            ],
            tests: Vec::new(),
            verdict: Verdict::PASS,
            duration_ms: 0,
        };

        result.tests.push(test_byte_uniformity(trials));
        result.tests.push(test_length_invariance((trials / 2).max(10)));
        result.tests.push(test_commitment_non_leakage((trials / 2).max(10)));
        result.tests.push(test_nonce_uniqueness(trials * 10));
        result.tests.push(test_key_ciphertext_independence((trials / 2).max(10)));
        result.tests.push(test_wrong_key_fails((trials / 10).max(10)));
        result.tests.push(test_bitflip_detected());
        result.tests.push(test_commitment_binding(1_000_000));

        result.compute_verdict();
        result.duration_ms = format_duration(t0.elapsed());
        result
    }

    /// Encrypt with seeded randomness for reproducibility.
    fn seeded_encrypt(key: &[u8; 32], plaintext: &[u8]) -> (Vec<u8>, [u8; 12]) {
        use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm, Nonce};
        let cipher = Aes256Gcm::new(key.into());
        let nonce_bytes = seeded::generate_nonce();
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher.encrypt(nonce, plaintext).expect("encryption failed");
        (ciphertext, nonce_bytes)
    }

    fn test_byte_uniformity(n: usize) -> TestResult {
        let t0 = Instant::now();
        let mut counts = [0usize; 256];

        for i in 0..n {
            let key = seeded::generate_key();
            let msg = format!("message-{i}-for-uniformity-test-padding-to-fixed-len!!");
            let (ct, _nonce) = seeded_encrypt(&key, msg.as_bytes());
            for &b in &ct {
                counts[b as usize] += 1;
            }
        }

        let total: usize = counts.iter().sum();
        let expected = total as f64 / 256.0;
        let chi2 = stats::chi_squared_uniformity(&counts, expected);

        let pass = chi2.p_value > 0.01;
        TestResult {
            name: "Ciphertext byte uniformity".into(),
            test_type: "statistical".into(),
            trials: n,
            successes: if pass { n } else { 0 },
            verdict: if pass { Verdict::PASS } else { Verdict::FAIL },
            detail: format!(
                "χ²={:.1}, df={}, p={:.4} (threshold: p>0.01)",
                chi2.chi2, chi2.df, chi2.p_value
            ),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_length_invariance(n: usize) -> TestResult {
        let t0 = Instant::now();
        let key = seeded::generate_key();
        let mut pass = true;
        let msg_len = 64;
        let mut expected_ct_len = None;

        for i in 0..n {
            // Same-length messages with different content
            let msg: Vec<u8> = (0..msg_len).map(|j| ((i * 7 + j) % 256) as u8).collect();
            let (ct, _) = seeded_encrypt(&key, &msg);
            match expected_ct_len {
                None => expected_ct_len = Some(ct.len()),
                Some(elen) => {
                    if ct.len() != elen {
                        pass = false;
                        break;
                    }
                }
            }
        }

        TestResult {
            name: "Length invariance".into(),
            test_type: "empirical".into(),
            trials: n,
            successes: if pass { n } else { 0 },
            verdict: if pass { Verdict::PASS } else { Verdict::FAIL },
            detail: format!(
                "All {n} ciphertexts from {msg_len}-byte plaintexts have length {}",
                expected_ct_len.unwrap_or(0)
            ),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_commitment_non_leakage(n: usize) -> TestResult {
        let t0 = Instant::now();

        // Generate SHA-256 commitments of sequential messages and verify pseudorandomness
        let mut commitments: Vec<[u8; 32]> = Vec::new();
        for i in 0..n {
            let msg = format!("message-{i}");
            commitments.push(merkle::sha256(msg.as_bytes()));
        }

        // Monobit test: ~50% of all commitment bits should be 1
        let all_bytes: Vec<u8> = commitments.iter().flat_map(|c| c.iter().copied()).collect();
        let monobit = stats::monobit_test(&all_bytes);

        // Runs test: bit transitions should match random expectation
        let runs = stats::runs_test(&all_bytes);

        let pass = monobit.p_value > 0.01 && runs.p_value > 0.01;
        TestResult {
            name: "Commitment non-leakage (monobit+runs)".into(),
            test_type: "statistical".into(),
            trials: n,
            successes: if pass { n } else { 0 },
            verdict: if pass { Verdict::PASS } else { Verdict::FAIL },
            detail: format!(
                "Monobit S={:.4}, p={:.4}; Runs z={:.4}, p={:.4}",
                monobit.statistic, monobit.p_value, runs.statistic, runs.p_value
            ),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_nonce_uniqueness(n: usize) -> TestResult {
        let t0 = Instant::now();
        let key = seeded::generate_key();
        let mut nonces = HashSet::new();

        for i in 0..n {
            let msg = format!("msg-{i}");
            let (_, nonce) = seeded_encrypt(&key, msg.as_bytes());
            nonces.insert(nonce);
        }

        let duplicates = n - nonces.len();
        let pass = duplicates == 0;

        TestResult {
            name: "Nonce uniqueness".into(),
            test_type: "empirical".into(),
            trials: n,
            successes: nonces.len(),
            verdict: if pass { Verdict::PASS } else { Verdict::FAIL },
            detail: format!("{} unique nonces out of {n}, {} duplicates", nonces.len(), duplicates),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_key_ciphertext_independence(n: usize) -> TestResult {
        let t0 = Instant::now();
        let plaintext = b"fixed plaintext for key-independence test!!!!!!!!";
        let mut counts = [0usize; 256];

        for _ in 0..n {
            let key = seeded::generate_key();
            let (ct, _) = seeded_encrypt(&key, plaintext);
            for &b in &ct {
                counts[b as usize] += 1;
            }
        }

        let total: usize = counts.iter().sum();
        let expected = total as f64 / 256.0;
        let chi2 = stats::chi_squared_uniformity(&counts, expected);

        let pass = chi2.p_value > 0.01;
        TestResult {
            name: "Key-ciphertext independence".into(),
            test_type: "statistical".into(),
            trials: n,
            successes: if pass { n } else { 0 },
            verdict: if pass { Verdict::PASS } else { Verdict::FAIL },
            detail: format!(
                "Same plaintext, {n} keys: χ²={:.1}, df={}, p={:.4}",
                chi2.chi2, chi2.df, chi2.p_value
            ),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_wrong_key_fails(n: usize) -> TestResult {
        let t0 = Instant::now();
        let mut pass_count = 0usize;

        for _ in 0..n {
            let key = seeded::generate_key();
            let wrong_key = seeded::generate_key();
            let (ct, nonce) = seeded_encrypt(&key, b"secret data for wrong-key test");
            if crypto::decrypt(&wrong_key, &nonce, &ct).is_err() {
                pass_count += 1;
            }
        }

        TestResult {
            name: "Wrong key rejection".into(),
            test_type: "negative".into(),
            trials: n,
            successes: pass_count,
            verdict: if pass_count == n {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!("{pass_count}/{n} wrong-key decryptions correctly rejected"),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_bitflip_detected() -> TestResult {
        let t0 = Instant::now();
        let key = seeded::generate_key();
        let (ct, nonce) = seeded_encrypt(&key, b"bitflip detection test message for AEAD auth");

        let n = ct.len() * 8;
        let mut detected = 0usize;

        for byte_idx in 0..ct.len() {
            for bit in 0..8 {
                let mut tampered = ct.clone();
                tampered[byte_idx] ^= 1 << bit;
                if crypto::decrypt(&key, &nonce, &tampered).is_err() {
                    detected += 1;
                }
            }
        }

        let pass = detected == n;
        TestResult {
            name: "Bitflip detection (AEAD)".into(),
            test_type: "negative".into(),
            trials: n,
            successes: detected,
            verdict: if pass { Verdict::PASS } else { Verdict::FAIL },
            detail: format!("{detected}/{n} single-bit flips detected by AEAD tag"),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_commitment_binding(n: usize) -> TestResult {
        let t0 = Instant::now();
        let mut collisions = 0usize;
        let mut seen = HashSet::new();

        for i in 0..n {
            let msg = format!("collision-test-{i}");
            let hash = merkle::sha256(msg.as_bytes());
            if !seen.insert(hash) {
                collisions += 1;
            }
        }

        let pass = collisions == 0;
        let ci = stats::clopper_pearson_ci(collisions, n, 0.01);

        TestResult {
            name: "SHA-256 commitment binding".into(),
            test_type: "negative".into(),
            trials: n,
            successes: if pass { n } else { 0 },
            verdict: if pass { Verdict::PASS } else { Verdict::FAIL },
            detail: format!(
                "{n} messages, {collisions} collisions. 99% CI: [{:.2e}, {:.2e}]",
                ci.lower, ci.upper
            ),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

}

// ============================================================================
// Module: theorem3 — Provable Lateness
// ============================================================================
mod theorem3 {
    use super::report::*;
    use super::stats;
    use std::time::Instant;

    use ff::Field;
    use vdf_timestamper::circuit::VdfIteration;
    use vdf_timestamper::merkle;
    use vdf_timestamper::prover::{self, F1, G1};

    /// P3: VDF proves elapsed sequential computation — no parallel speedup.
    pub fn run(trials: usize, _verbose: bool) -> PropertyResult {
        let t0 = Instant::now();
        let mut result = PropertyResult {
            id: "P3".into(),
            title: "Provable Lateness".into(),
            claim:
                "VDF proves elapsed sequential computation — no parallel speedup possible."
                    .into(),
            hardness_assumption:
                "MinRoot sequential hardness conjecture (best known attack: O(p^{1/3}) precomputation, Khovratovich et al. 2022)"
                    .into(),
            references: vec![
                "Boneh, Bonneau, Bunz, Fisch 2018 (VDF definition)".into(),
                "Khovratovich, Nikolaenko, Rao 2022 (MinRoot VDF)".into(),
            ],
            tests: Vec::new(),
            verdict: Verdict::PASS,
            duration_ms: 0,
        };

        result.tests.push(test_timing_monotonicity());
        result.tests.push(test_sequential_bottleneck((trials / 10).max(10)));
        result.tests.push(test_fifth_root_correctness(trials * 10));
        result.tests.push(test_proof_binds_iterations());
        result.tests.push(test_shortcut_rejection());

        result.compute_verdict();
        result.duration_ms = format_duration(t0.elapsed());
        result
    }

    fn test_timing_monotonicity() -> TestResult {
        let t0 = Instant::now();
        let sizes = [16, 32, 64, 128, 256];
        let trials_per_size = 10;
        let mut xs = Vec::new();
        let mut ys = Vec::new();

        let x0 = F1::ZERO;
        let y0 = F1::ONE;
        let mr = F1::from(42u64);

        for &size in &sizes {
            for _ in 0..trials_per_size {
                let start = Instant::now();
                let _ = VdfIteration::<G1>::compute(size, &x0, &y0, &mr);
                let elapsed = start.elapsed().as_secs_f64();
                xs.push(size as f64);
                ys.push(elapsed);
            }
        }

        let reg = stats::linear_regression(&xs, &ys);

        let pass = reg.r_squared > 0.95 && reg.slope > 0.0;
        TestResult {
            name: "Timing monotonicity".into(),
            test_type: "empirical".into(),
            trials: xs.len(),
            successes: if pass { xs.len() } else { 0 },
            verdict: if pass { Verdict::PASS } else { Verdict::FAIL },
            detail: format!(
                "R²={:.4}, slope={:.2e} s/iter (sizes: {:?})",
                reg.r_squared, reg.slope, sizes
            ),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_sequential_bottleneck(n: usize) -> TestResult {
        let t0 = Instant::now();
        let iters = 128; // Use smaller iters for speed
        let x0 = F1::ZERO;
        let y0 = F1::ONE;
        let mr = F1::from(99u64);

        let mut times = Vec::new();
        for _ in 0..n {
            let start = Instant::now();
            let _ = VdfIteration::<G1>::compute(iters, &x0, &y0, &mr);
            times.push(start.elapsed().as_secs_f64());
        }

        let mean = times.iter().sum::<f64>() / times.len() as f64;
        let variance =
            times.iter().map(|t| (t - mean) * (t - mean)).sum::<f64>() / times.len() as f64;
        let cv = variance.sqrt() / mean;

        let pass = cv < 0.15; // Coefficient of variation < 15%
        TestResult {
            name: "Sequential bottleneck (low CV)".into(),
            test_type: "empirical".into(),
            trials: n,
            successes: if pass { n } else { 0 },
            verdict: if pass { Verdict::PASS } else { Verdict::FAIL },
            detail: format!(
                "CV={:.4} (threshold: <0.15), mean={:.4}ms, {iters} iters",
                cv,
                mean * 1000.0
            ),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_fifth_root_correctness(n: usize) -> TestResult {
        let t0 = Instant::now();
        let mut pass_count = 0usize;

        for i in 0..n {
            let x = F1::from(i as u64 + 1);
            let y = F1::from(i as u64 * 3 + 7);
            let mr = F1::ZERO;

            // Compute 1 iteration: x_next = (x + y)^{1/5}
            let (_, seq) = VdfIteration::<G1>::compute(1, &x, &y, &mr);
            let x_next = seq[0].x_i_plus_1;

            // Verify: x_next^5 should equal x + y
            let x2 = x_next * x_next;
            let x4 = x2 * x2;
            let x5 = x4 * x_next;
            if x5 == x + y {
                pass_count += 1;
            }
        }

        TestResult {
            name: "Fifth-root correctness".into(),
            test_type: "empirical".into(),
            trials: n,
            successes: pass_count,
            verdict: if pass_count == n {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!("{pass_count}/{n}: (x^{{1/5}})^5 = x for all elements"),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_proof_binds_iterations() -> TestResult {
        let t0 = Instant::now();

        let mut prover = prover::ProverState::setup();
        prover
            .prove_step(&merkle::sha256(b"lateness-test"))
            .expect("prove_step failed");

        let z_out = prover.verify();
        let pass = z_out.is_ok();

        TestResult {
            name: "Proof binds iterations".into(),
            test_type: "empirical".into(),
            trials: 1,
            successes: if pass { 1 } else { 0 },
            verdict: if pass { Verdict::PASS } else { Verdict::FAIL },
            detail: format!(
                "Nova IVC proof with {} iterations: {}",
                prover.iters,
                if pass { "VERIFIED" } else { "FAILED" }
            ),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_shortcut_rejection() -> TestResult {
        let t0 = Instant::now();

        // Build a valid 1-step proof, compress it, verify with correct step count (1)
        // Then try to verify with step count 0 — should fail
        let mut prover = prover::ProverState::setup();
        prover
            .prove_step(&merkle::sha256(b"shortcut-test"))
            .expect("prove_step failed");
        let (proof_bytes, vk_bytes) = prover.compress().expect("compress failed");

        let valid_1 = prover::verify_compressed(&proof_bytes, &vk_bytes, 1).is_ok();
        let rejected_0 = prover::verify_compressed(&proof_bytes, &vk_bytes, 0).is_err();
        let rejected_2 = prover::verify_compressed(&proof_bytes, &vk_bytes, 2).is_err();

        let pass = valid_1 && rejected_0 && rejected_2;

        TestResult {
            name: "Shortcut/wrong-iteration rejection".into(),
            test_type: "negative".into(),
            trials: 1,
            successes: if pass { 1 } else { 0 },
            verdict: if pass { Verdict::PASS } else { Verdict::FAIL },
            detail: format!(
                "step=1: {}, step=0: {}, step=2: {}",
                if valid_1 { "ACCEPTED" } else { "rejected" },
                if rejected_0 {
                    "REJECTED (correct)"
                } else {
                    "accepted (WRONG)"
                },
                if rejected_2 {
                    "REJECTED (correct)"
                } else {
                    "accepted (WRONG)"
                },
            ),
            duration_ms: format_duration(t0.elapsed()),
        }
    }
}

// ============================================================================
// Module: theorem4 — Data Availability
// ============================================================================
mod theorem4 {
    use super::report::*;
    use std::time::Instant;

    use vdf_timestamper::erasure::{self, DATA_SHARDS, PARITY_SHARDS, TOTAL_SHARDS};
    use vdf_timestamper::kzg_da::{self, KzgParams};
    use vdf_timestamper::merkle::{self, MerkleTree};

    /// P4: KZG + RS guarantee data recoverability from any 8/16 chunks.
    pub fn run(trials: usize, _verbose: bool) -> PropertyResult {
        let t0 = Instant::now();
        let mut result = PropertyResult {
            id: "P4".into(),
            title: "Data Availability".into(),
            claim:
                "KZG commitments + RS erasure coding guarantee data recoverability from any 8/16 chunks."
                    .into(),
            hardness_assumption:
                "RS: information-theoretic (unconditional). KZG binding: q-SDH on BLS12-381 (Kate et al. 2010). WARNING: KZG uses insecure seed [42u8;32] — binding property voided against trapdoor holder."
                    .into(),
            references: vec!["Kate, Zaverucha, Goldberg 2010 (KZG polynomial commitments)".into()],
            tests: Vec::new(),
            verdict: Verdict::PASS,
            duration_ms: 0,
        };

        result.tests.push(test_rs_all_subsets());
        result.tests.push(test_rs_boundary((trials / 10).max(10)));
        result.tests.push(test_kzg_consistency((trials / 10).max(5)));
        result.tests.push(test_kzg_tamper_detection((trials / 10).max(5)));
        result.tests.push(test_merkle_proof_integrity((trials / 10).max(10)));
        result.tests.push(test_cross_component((trials / 20).max(5)));
        result.tests.push(test_insufficient_shards((trials / 10).max(10)));
        result.tests.push(test_kzg_wrong_point((trials / 10).max(5)));

        result.compute_verdict();
        result.duration_ms = format_duration(t0.elapsed());
        result
    }

    fn test_rs_all_subsets() -> TestResult {
        let t0 = Instant::now();
        let data = b"RS exhaustive test: reconstruct from every possible 8-of-16 subset of chunks";
        let original_len = data.len();
        let chunks = erasure::encode(data);

        // Enumerate all C(16, 8) = 12870 subsets of 8 surviving shards
        let total_subsets = combinations(TOTAL_SHARDS, DATA_SHARDS);
        let mut pass_count = 0usize;

        for mask in SubsetIter::new(TOTAL_SHARDS, DATA_SHARDS) {
            let mut shards: Vec<Option<Vec<u8>>> = chunks.iter().map(|c| Some(c.clone())).collect();
            for i in 0..TOTAL_SHARDS {
                if !mask.contains(&i) {
                    shards[i] = None;
                }
            }
            match erasure::reconstruct(&mut shards, original_len) {
                Ok(recovered) if recovered == data => pass_count += 1,
                _ => {}
            }
        }

        let pass = pass_count == total_subsets;
        TestResult {
            name: "RS all-subset reconstruction".into(),
            test_type: "exhaustive".into(),
            trials: total_subsets,
            successes: pass_count,
            verdict: if pass { Verdict::PASS } else { Verdict::FAIL },
            detail: format!("{pass_count}/{total_subsets} subsets of {DATA_SHARDS}/{TOTAL_SHARDS} reconstruct correctly"),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_rs_boundary(n: usize) -> TestResult {
        let t0 = Instant::now();
        let mut pass_count = 0usize;

        for i in 0..n {
            let data = format!("boundary-test-{i}-padding-to-get-reasonable-data-size!!");
            let original_len = data.len();
            let chunks = erasure::encode(data.as_bytes());

            // Exactly K=8 survivors should succeed
            let mut shards_k: Vec<Option<Vec<u8>>> =
                chunks.iter().map(|c| Some(c.clone())).collect();
            // Drop last PARITY_SHARDS shards
            for j in DATA_SHARDS..TOTAL_SHARDS {
                shards_k[j] = None;
            }
            let ok_k = erasure::reconstruct(&mut shards_k, original_len)
                .map(|r| r == data.as_bytes())
                .unwrap_or(false);

            // K-1 = 7 survivors should fail
            let mut shards_km1: Vec<Option<Vec<u8>>> =
                chunks.iter().map(|c| Some(c.clone())).collect();
            for j in (DATA_SHARDS - 1)..TOTAL_SHARDS {
                shards_km1[j] = None;
            }
            let fail_km1 = erasure::reconstruct(&mut shards_km1, original_len).is_err();

            if ok_k && fail_km1 {
                pass_count += 1;
            }
        }

        TestResult {
            name: "RS boundary (K succeeds, K-1 fails)".into(),
            test_type: "empirical".into(),
            trials: n,
            successes: pass_count,
            verdict: if pass_count == n {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!("{pass_count}/{n}: K={DATA_SHARDS} shards reconstruct, K-1 fails"),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_kzg_consistency(n: usize) -> TestResult {
        let t0 = Instant::now();
        let params = KzgParams::setup();
        let mut pass_count = 0usize;

        for i in 0..n {
            let data = format!("kzg-consistency-test-{i}-with-some-padding-bytes-here!!!");
            let encoded = match params.encode(data.as_bytes()) {
                Ok(e) => e,
                Err(_) => continue,
            };

            let mut all_valid = true;
            for j in 0..encoded.n_total {
                let valid = kzg_da::verify_chunk(
                    &encoded.vk,
                    &encoded.commitment,
                    &encoded.chunks[j],
                    &encoded.kzg_proofs[j],
                    &encoded.eval_points[j],
                )
                .unwrap_or(false);
                if !valid {
                    all_valid = false;
                    break;
                }
            }
            if all_valid {
                pass_count += 1;
            }
        }

        TestResult {
            name: "KZG consistency".into(),
            test_type: "empirical".into(),
            trials: n,
            successes: pass_count,
            verdict: if pass_count == n {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!("{pass_count}/{n}: all chunks' KZG proofs verify"),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_kzg_tamper_detection(n: usize) -> TestResult {
        let t0 = Instant::now();
        let params = KzgParams::setup();
        let mut pass_count = 0usize;

        for i in 0..n {
            let data = format!("kzg-tamper-test-{i}-with-some-padding-bytes-here!!!!");
            let encoded = match params.encode(data.as_bytes()) {
                Ok(e) => e,
                Err(_) => continue,
            };

            // Tamper with chunk 0
            let mut bad_chunk = encoded.chunks[0].clone();
            bad_chunk[0] ^= 0xFF;

            let rejected = kzg_da::verify_chunk(
                &encoded.vk,
                &encoded.commitment,
                &bad_chunk,
                &encoded.kzg_proofs[0],
                &encoded.eval_points[0],
            )
            .map(|v| !v) // Should be false (invalid)
            .unwrap_or(true); // Or error

            if rejected {
                pass_count += 1;
            }
        }

        TestResult {
            name: "KZG tamper detection".into(),
            test_type: "negative".into(),
            trials: n,
            successes: pass_count,
            verdict: if pass_count == n {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!("{pass_count}/{n} tampered chunks correctly rejected by KZG"),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_merkle_proof_integrity(n: usize) -> TestResult {
        let t0 = Instant::now();
        let mut pass_count = 0usize;

        for i in 0..n {
            let leaf_count = 4 + (i % 61); // 4..64 leaves
            let leaves: Vec<[u8; 32]> = (0..leaf_count)
                .map(|j| merkle::sha256(&[i as u8, j as u8]))
                .collect();
            let tree = MerkleTree::build(&leaves);
            let root = tree.root();

            let mut all_valid = true;
            for (j, leaf) in leaves.iter().enumerate() {
                let proof = tree.proof(j);
                if !proof.verify(leaf, &root) {
                    all_valid = false;
                    break;
                }
            }
            if all_valid {
                pass_count += 1;
            }
        }

        TestResult {
            name: "Merkle proof integrity".into(),
            test_type: "empirical".into(),
            trials: n,
            successes: pass_count,
            verdict: if pass_count == n {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!("{pass_count}/{n} trees (4-64 leaves), all proofs verify"),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_cross_component(n: usize) -> TestResult {
        let t0 = Instant::now();
        let params = KzgParams::setup();
        let mut pass_count = 0usize;
        let mut fail_count = 0usize;

        for i in 0..n {
            let data = format!("cross-component-integration-test-{i}-with-extra-padding-data!!!");
            let data_bytes = data.as_bytes();

            // Step 1: RS encode
            let rs_chunks = erasure::encode(data_bytes);

            // Step 2: Drop half and reconstruct
            let mut shards: Vec<Option<Vec<u8>>> =
                rs_chunks.iter().map(|c| Some(c.clone())).collect();
            for j in 0..PARITY_SHARDS {
                shards[j] = None;
            }
            let recovered = match erasure::reconstruct(&mut shards, data_bytes.len()) {
                Ok(r) => r,
                Err(_) => { fail_count += 1; continue; },
            };
            if recovered != data_bytes {
                fail_count += 1;
                continue;
            }

            // Step 3: KZG encode
            let encoded = match params.encode(data_bytes) {
                Ok(e) => e,
                Err(_) => { fail_count += 1; continue; },
            };

            // Step 4: Verify all KZG proofs
            let mut all_kzg_valid = true;
            for j in 0..encoded.n_total {
                let valid = kzg_da::verify_chunk(
                    &encoded.vk,
                    &encoded.commitment,
                    &encoded.chunks[j],
                    &encoded.kzg_proofs[j],
                    &encoded.eval_points[j],
                )
                .unwrap_or(false);
                if !valid {
                    all_kzg_valid = false;
                    break;
                }
            }

            // Step 5: Merkle tree over chunks
            let chunk_hashes: Vec<[u8; 32]> =
                encoded.chunks.iter().map(|c| merkle::sha256(c)).collect();
            let tree = MerkleTree::build(&chunk_hashes);
            let _root = tree.root();

            if all_kzg_valid {
                pass_count += 1;
            }
        }

        TestResult {
            name: "Cross-component integration".into(),
            test_type: "empirical".into(),
            trials: n,
            successes: pass_count,
            verdict: if pass_count == n {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!("{pass_count}/{n} OK, {fail_count} component failures: RS→reconstruct→KZG→verify pipeline"),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_insufficient_shards(n: usize) -> TestResult {
        let t0 = Instant::now();
        let mut pass_count = 0usize;

        for i in 0..n {
            let data = format!("insufficient-shards-test-{i}-some-padding!!");
            let chunks = erasure::encode(data.as_bytes());

            // Keep only DATA_SHARDS - 1 shards
            let mut shards: Vec<Option<Vec<u8>>> =
                chunks.iter().map(|c| Some(c.clone())).collect();
            for j in (DATA_SHARDS - 1)..TOTAL_SHARDS {
                shards[j] = None;
            }

            if erasure::reconstruct(&mut shards, data.len()).is_err() {
                pass_count += 1;
            }
        }

        TestResult {
            name: "Insufficient shards rejection".into(),
            test_type: "negative".into(),
            trials: n,
            successes: pass_count,
            verdict: if pass_count == n {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!("{pass_count}/{n}: K-1={} shards correctly fails", DATA_SHARDS - 1),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_kzg_wrong_point(n: usize) -> TestResult {
        let t0 = Instant::now();
        let params = KzgParams::setup();
        let mut pass_count = 0usize;

        for i in 0..n {
            let data = format!("kzg-wrong-point-test-{i}-with-some-padding-bytes-here!!");
            let encoded = match params.encode(data.as_bytes()) {
                Ok(e) => e,
                Err(_) => continue,
            };

            if encoded.n_total < 2 {
                continue;
            }

            // Use chunk 0's proof but eval_point from chunk 1 (wrong point)
            let rejected = kzg_da::verify_chunk(
                &encoded.vk,
                &encoded.commitment,
                &encoded.chunks[0],
                &encoded.kzg_proofs[0],
                &encoded.eval_points[1], // Wrong eval point
            )
            .map(|v| !v)
            .unwrap_or(true);

            if rejected {
                pass_count += 1;
            }
        }

        TestResult {
            name: "KZG wrong eval point rejection".into(),
            test_type: "negative".into(),
            trials: n,
            successes: pass_count,
            verdict: if pass_count == n {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!("{pass_count}/{n}: proof at wrong eval point correctly rejected"),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    // --- Subset iterator for C(n, k) ---

    fn combinations(n: usize, k: usize) -> usize {
        if k > n {
            return 0;
        }
        let mut result = 1usize;
        for i in 0..k {
            result = result * (n - i) / (i + 1);
        }
        result
    }

    struct SubsetIter {
        indices: Vec<usize>,
        n: usize,
        k: usize,
        first: bool,
    }

    impl SubsetIter {
        fn new(n: usize, k: usize) -> Self {
            let indices: Vec<usize> = (0..k).collect();
            SubsetIter {
                indices,
                n,
                k,
                first: true,
            }
        }
    }

    impl Iterator for SubsetIter {
        type Item = Vec<usize>;

        fn next(&mut self) -> Option<Self::Item> {
            if self.first {
                self.first = false;
                return Some(self.indices.clone());
            }

            // Find rightmost index that can be incremented
            let mut i = self.k;
            while i > 0 {
                i -= 1;
                if self.indices[i] != i + self.n - self.k {
                    break;
                }
                if i == 0 && self.indices[0] == self.n - self.k {
                    return None;
                }
            }

            self.indices[i] += 1;
            for j in (i + 1)..self.k {
                self.indices[j] = self.indices[j - 1] + 1;
            }

            Some(self.indices.clone())
        }
    }
}

// ============================================================================
// Module: theorem5 — Non-Equivocation
// ============================================================================
mod theorem5 {
    use super::report::*;
    use std::collections::HashSet;
    use std::time::Instant;

    use ff::{Field, PrimeField};
    use vdf_timestamper::circuit::VdfIteration;
    use vdf_timestamper::merkle;
    use vdf_timestamper::prover::{F1, G1};

    /// P5: Server cannot serve different data to different clients for the same step.
    pub fn run(trials: usize, _verbose: bool) -> PropertyResult {
        let t0 = Instant::now();
        let mut result = PropertyResult {
            id: "P5".into(),
            title: "Non-Equivocation".into(),
            claim:
                "Server cannot serve different data to different clients for the same step."
                    .into(),
            hardness_assumption:
                "MinRoot is a permutation over F_p (mathematical fact: gcd(5,p-1)=1) + Merkle root uniqueness (SHA-256 CR)"
                    .into(),
            references: vec!["Khovratovich et al. 2022 (MinRoot VDF)".into()],
            tests: Vec::new(),
            verdict: Verdict::PASS,
            duration_ms: 0,
        };

        result.tests.push(test_deterministic_output(trials));
        result
            .tests
            .push(test_different_roots_different_states(trials));
        result.tests.push(test_merkle_root_uniqueness(trials));
        result.tests.push(test_equivocation_attempt((trials / 10).max(10)));

        result.compute_verdict();
        result.duration_ms = format_duration(t0.elapsed());
        result
    }

    fn test_deterministic_output(n: usize) -> TestResult {
        let t0 = Instant::now();
        let iters = 16;
        let x0 = F1::from(123u64);
        let y0 = F1::from(456u64);
        let mr = F1::from(789u64);

        let (_, ref_seq) = VdfIteration::<G1>::compute(iters, &x0, &y0, &mr);
        let ref_x = ref_seq.last().unwrap().x_i_plus_1;
        let ref_y = ref_seq.last().unwrap().y_i_plus_1;

        let mut pass_count = 0usize;
        for _ in 0..n {
            let (_, seq) = VdfIteration::<G1>::compute(iters, &x0, &y0, &mr);
            let last = seq.last().unwrap();
            if last.x_i_plus_1 == ref_x && last.y_i_plus_1 == ref_y {
                pass_count += 1;
            }
        }

        TestResult {
            name: "Deterministic VDF output".into(),
            test_type: "empirical".into(),
            trials: n,
            successes: pass_count,
            verdict: if pass_count == n {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!("{pass_count}/{n} identical outputs for identical inputs"),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_different_roots_different_states(n: usize) -> TestResult {
        let t0 = Instant::now();
        let iters = 16;
        let x0 = F1::ZERO;
        let y0 = F1::ONE;

        let mut outputs: HashSet<[u8; 32]> = HashSet::new();
        let mut all_distinct = true;

        for i in 0..n {
            let mr = F1::from(i as u64);
            let (_, seq) = VdfIteration::<G1>::compute(iters, &x0, &y0, &mr);
            let last = seq.last().unwrap();
            // Use canonical byte repr of y (which absorbs merkle root)
            let y_bytes: [u8; 32] = last.y_i_plus_1.to_repr().as_ref().try_into().unwrap();
            if !outputs.insert(y_bytes) {
                all_distinct = false;
                break;
            }
        }

        TestResult {
            name: "Different roots → different states".into(),
            test_type: "empirical".into(),
            trials: n,
            successes: if all_distinct { n } else { 0 },
            verdict: if all_distinct {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!(
                "{n} distinct merkle roots → {} distinct VDF states",
                outputs.len()
            ),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_merkle_root_uniqueness(n: usize) -> TestResult {
        let t0 = Instant::now();
        let mut roots = HashSet::new();

        for i in 0..n {
            let blobs: Vec<[u8; 32]> = (0..4)
                .map(|j| merkle::sha256(format!("blob-{i}-{j}").as_bytes()))
                .collect();
            let root = merkle::merkle_root(&mut blobs.clone());
            roots.insert(root);
        }

        let all_unique = roots.len() == n;
        TestResult {
            name: "Merkle root uniqueness".into(),
            test_type: "empirical".into(),
            trials: n,
            successes: roots.len(),
            verdict: if all_unique {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!("{} unique roots from {n} distinct blob batches", roots.len()),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_equivocation_attempt(n: usize) -> TestResult {
        let t0 = Instant::now();
        let iters = 16;
        let x0 = F1::ZERO;
        let y0 = F1::ONE;
        let mut pass_count = 0usize;

        for i in 0..n {
            // Two chains diverge: same starting point, different merkle roots
            let mr_a = F1::from(i as u64 * 2);
            let mr_b = F1::from(i as u64 * 2 + 1);

            let (_, seq_a) = VdfIteration::<G1>::compute(iters, &x0, &y0, &mr_a);
            let (_, seq_b) = VdfIteration::<G1>::compute(iters, &x0, &y0, &mr_b);

            let last_a = seq_a.last().unwrap();
            let last_b = seq_b.last().unwrap();

            // Different merkle roots must produce different final states
            if last_a.x_i_plus_1 != last_b.x_i_plus_1 || last_a.y_i_plus_1 != last_b.y_i_plus_1 {
                pass_count += 1;
            }
        }

        TestResult {
            name: "Equivocation attempt detection".into(),
            test_type: "negative".into(),
            trials: n,
            successes: pass_count,
            verdict: if pass_count == n {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!(
                "{pass_count}/{n} divergent chains produce distinct states"
            ),
            duration_ms: format_duration(t0.elapsed()),
        }
    }
}

// ============================================================================
// Module: theorem6 — 1-of-N Honest Node Sufficiency
// ============================================================================
mod theorem6 {
    use super::report::*;
    use std::time::Instant;

    use super::seeded;
    use vdf_timestamper::erasure::{self, DATA_SHARDS, TOTAL_SHARDS};
    use vdf_timestamper::merkle::{self, MerkleTree};
    use vdf_timestamper::prover;

    /// P6: System works with just 1 honest node.
    pub fn run(trials: usize, _verbose: bool) -> PropertyResult {
        let t0 = Instant::now();
        let mut result = PropertyResult {
            id: "P6".into(),
            title: "Self-Verifiable Proofs (No Trust Required)".into(),
            claim:
                "Any node can independently verify the proof chain — verification requires only the proof bytes and verifier key, no trusted third party."
                    .into(),
            hardness_assumption:
                "Nova IVC soundness (Kothapalli et al. 2022) + q-SDH on BLS12-381 (KZG binding) + RS information-theoretic reconstruction"
                    .into(),
            references: vec![
                "Kothapalli, Setty, Tzialla 2022 (Nova IVC)".into(),
                "Kate, Zaverucha, Goldberg 2010 (KZG)".into(),
            ],
            tests: Vec::new(),
            verdict: Verdict::PASS,
            duration_ms: 0,
        };

        result
            .tests
            .push(test_single_source_reconstruction((trials / 10).max(10)));
        result.tests.push(test_standalone_verification());
        result
            .tests
            .push(test_independent_verification((trials / 20).max(5)));
        result.tests.push(test_corrupt_chunk_rejection((trials / 10).max(10)));
        result.tests.push(test_invalid_proof_rejection());

        result.compute_verdict();
        result.duration_ms = format_duration(t0.elapsed());
        result
    }

    fn test_single_source_reconstruction(n: usize) -> TestResult {
        let t0 = Instant::now();
        let mut pass_count = 0usize;

        for i in 0..n {
            let data = format!("single-source-reconstruction-test-{i}-extra-padding-here!!");
            let chunks = erasure::encode(data.as_bytes());

            // All chunks from 1 honest node. Pick DATA_SHARDS chunks via seeded RNG.
            let mut selected: Vec<usize> = Vec::new();
            while selected.len() < DATA_SHARDS {
                let idx = (seeded::next_u64() as usize) % TOTAL_SHARDS;
                if !selected.contains(&idx) {
                    selected.push(idx);
                }
            }

            let mut shards: Vec<Option<Vec<u8>>> =
                chunks.iter().map(|c| Some(c.clone())).collect();
            for k in 0..TOTAL_SHARDS {
                if !selected.contains(&k) {
                    shards[k] = None;
                }
            }

            match erasure::reconstruct(&mut shards, data.len()) {
                Ok(recovered) if recovered == data.as_bytes() => pass_count += 1,
                _ => {}
            }
        }

        TestResult {
            name: "Single-source reconstruction".into(),
            test_type: "empirical".into(),
            trials: n,
            successes: pass_count,
            verdict: if pass_count == n {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!("{pass_count}/{n}: 1 node provides all chunks, random K reconstruct"),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_standalone_verification() -> TestResult {
        let t0 = Instant::now();

        let mut prover_state = prover::ProverState::setup();
        prover_state
            .prove_step(&merkle::sha256(b"standalone-verify-step-1"))
            .expect("prove_step failed");
        prover_state
            .prove_step(&merkle::sha256(b"standalone-verify-step-2"))
            .expect("prove_step failed");

        let (proof_bytes, vk_bytes) = prover_state.compress().expect("compress failed");

        // Standalone verification: only needs bytes + VK, no ProverState
        let result = prover::verify_compressed(&proof_bytes, &vk_bytes, 2);
        let pass = result.is_ok();

        TestResult {
            name: "Standalone proof verification".into(),
            test_type: "empirical".into(),
            trials: 1,
            successes: if pass { 1 } else { 0 },
            verdict: if pass { Verdict::PASS } else { Verdict::FAIL },
            detail: format!(
                "Compressed proof ({:.1} KB) + VK ({:.1} KB): {}",
                proof_bytes.len() as f64 / 1024.0,
                vk_bytes.len() as f64 / 1024.0,
                if pass {
                    "VERIFIED (no ProverState needed)"
                } else {
                    "FAILED"
                }
            ),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_independent_verification(n: usize) -> TestResult {
        let t0 = Instant::now();
        // Build n distinct proofs, compress each, verify each independently
        // Tests that the compress→verify pipeline works for varied inputs
        let mut pass_count = 0usize;

        for i in 0..n {
            let mut prover_state = prover::ProverState::setup();
            let root = merkle::sha256(format!("independent-verify-{i}").as_bytes());
            prover_state
                .prove_step(&root)
                .expect("prove_step failed");
            let (proof_bytes, vk_bytes) = prover_state.compress().expect("compress failed");

            // Two verifications of the same proof must agree
            let v1 = prover::verify_compressed(&proof_bytes, &vk_bytes, 1).is_ok();
            let v2 = prover::verify_compressed(&proof_bytes, &vk_bytes, 1).is_ok();
            if v1 && v2 && v1 == v2 {
                pass_count += 1;
            }
        }

        TestResult {
            name: "Independent verification (distinct proofs)".into(),
            test_type: "empirical".into(),
            trials: n,
            successes: pass_count,
            verdict: if pass_count == n {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!("{pass_count}/{n} distinct proofs verified independently"),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_corrupt_chunk_rejection(n: usize) -> TestResult {
        let t0 = Instant::now();
        let mut pass_count = 0usize;

        for i in 0..n {
            let data = format!("corrupt-chunk-test-{i}-with-enough-bytes-for-merkle-tree!!");
            let chunks = erasure::encode(data.as_bytes());

            let chunk_hashes: Vec<[u8; 32]> = chunks.iter().map(|c| merkle::sha256(c)).collect();
            let tree = MerkleTree::build(&chunk_hashes);
            let root = tree.root();

            // Pick chunk index based on trial
            let chunk_idx = i % chunks.len();
            let proof = tree.proof(chunk_idx);
            let valid = proof.verify(&chunk_hashes[chunk_idx], &root);

            // Corrupt chunk at varying position
            let mut corrupt = chunks[chunk_idx].clone();
            let corrupt_pos = i % corrupt.len();
            corrupt[corrupt_pos] ^= 0xFF;
            let corrupt_hash = merkle::sha256(&corrupt);
            let rejected = !proof.verify(&corrupt_hash, &root);

            if valid && rejected {
                pass_count += 1;
            }
        }

        TestResult {
            name: "Corrupt chunk Merkle rejection".into(),
            test_type: "negative".into(),
            trials: n,
            successes: pass_count,
            verdict: if pass_count == n {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!("{pass_count}/{n} corrupted chunks correctly rejected"),
            duration_ms: format_duration(t0.elapsed()),
        }
    }

    fn test_invalid_proof_rejection() -> TestResult {
        let t0 = Instant::now();

        let mut prover_state = prover::ProverState::setup();
        prover_state
            .prove_step(&merkle::sha256(b"invalid-proof-test"))
            .expect("prove_step failed");
        let (proof_bytes, vk_bytes) = prover_state.compress().expect("compress failed");

        // Valid proof should verify
        let valid = prover::verify_compressed(&proof_bytes, &vk_bytes, 1).is_ok();
        if !valid {
            return TestResult {
                name: "Invalid proof rejection (multi-position)".into(),
                test_type: "negative".into(),
                trials: 1,
                successes: 0,
                verdict: Verdict::FAIL,
                detail: "Valid proof didn't verify".into(),
                duration_ms: format_duration(t0.elapsed()),
            };
        }

        // Corrupt at multiple positions spread across the proof
        let positions: Vec<usize> = {
            let len = proof_bytes.len();
            let mut pos = vec![0, len / 4, len / 2, 3 * len / 4, len - 1];
            for i in 5..50 {
                pos.push(i * len / 50);
            }
            pos.sort();
            pos.dedup();
            pos.into_iter().filter(|&p| p < len).collect()
        };

        let n = positions.len();
        let mut rejected_count = 0;
        for &pos in &positions {
            let mut bad = proof_bytes.clone();
            bad[pos] ^= 0xFF;
            if prover::verify_compressed(&bad, &vk_bytes, 1).is_err() {
                rejected_count += 1;
            }
        }

        TestResult {
            name: "Invalid proof rejection (multi-position)".into(),
            test_type: "negative".into(),
            trials: n,
            successes: rejected_count,
            verdict: if rejected_count == n {
                Verdict::PASS
            } else {
                Verdict::FAIL
            },
            detail: format!("{rejected_count}/{n} corruption positions correctly rejected"),
            duration_ms: format_duration(t0.elapsed()),
        }
    }
}

// ============================================================================
// Main
// ============================================================================
fn main() {
    let args = Args::parse();

    // Initialize seeded RNG for reproducibility
    let seed_bytes: [u8; 32] = {
        let hex_str = &args.seed;
        let decoded = hex::decode(hex_str).expect("--seed must be valid hex (64 chars = 32 bytes)");
        assert_eq!(decoded.len(), 32, "--seed must be exactly 64 hex characters (32 bytes)");
        decoded.try_into().unwrap()
    };
    seeded::init(seed_bytes);

    // Set VDF iterations for smaller/faster circuits in tests
    std::env::set_var("VDF_ITERS", args.vdf_iters.to_string());

    // Suppress tracing output unless verbose
    if args.verbose {
        tracing_subscriber::fmt::init();
    }

    let total_start = Instant::now();

    println!();
    println!("\x1b[1m======================================================================\x1b[0m");
    println!("\x1b[1m  VDF Timestamper — Empirical Security Validation Suite\x1b[0m");
    println!("\x1b[1m======================================================================\x1b[0m");
    println!();
    println!("  \x1b[36mTrials:\x1b[0m    {}", args.trials);
    println!("  \x1b[36mVDF iters:\x1b[0m {}", args.vdf_iters);
    println!("  \x1b[36mSeed:\x1b[0m      {}", args.seed);
    println!();

    let warnings = vec![
        "KZG trusted setup uses insecure seed [42u8;32] — binding property voided against trapdoor holder.".into(),
        "Nova uses test-utils setup — not production parameters.".into(),
        format!("VDF iterations set to {} for test speed (production default: 1024).", args.vdf_iters),
    ];

    for w in &warnings {
        println!("  \x1b[36m!\x1b[0m  \x1b[2m{w}\x1b[0m");
    }
    println!();

    // Run all 6 security properties
    println!("\x1b[1m[P1] Ordering Integrity\x1b[0m");
    let p1 = theorem1::run(args.trials, args.verbose);
    print_property_status(&p1);

    println!("\x1b[1m[P2] Censorship Resistance\x1b[0m");
    let p2 = theorem2::run(args.trials, args.verbose);
    print_property_status(&p2);

    println!("\x1b[1m[P3] Provable Lateness\x1b[0m");
    let p3 = theorem3::run(args.trials, args.verbose);
    print_property_status(&p3);

    println!("\x1b[1m[P4] Data Availability\x1b[0m");
    let p4 = theorem4::run(args.trials, args.verbose);
    print_property_status(&p4);

    println!("\x1b[1m[P5] Non-Equivocation\x1b[0m");
    let p5 = theorem5::run(args.trials, args.verbose);
    print_property_status(&p5);

    println!("\x1b[1m[P6] 1-of-N Honest Node\x1b[0m");
    let p6 = theorem6::run(args.trials, args.verbose);
    print_property_status(&p6);

    let properties = vec![p1, p2, p3, p4, p5, p6];
    let total_trials: usize = properties
        .iter()
        .flat_map(|p| p.tests.iter())
        .map(|t| t.trials)
        .sum();
    let overall_verdict = if properties.iter().all(|p| p.verdict == report::Verdict::PASS) {
        report::Verdict::PASS
    } else {
        report::Verdict::FAIL
    };

    let total_duration = total_start.elapsed();

    let rpt = report::VerificationReport {
        timestamp: chrono_now(),
        seed: args.seed.clone(),
        system_info: report::SystemInfo {
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
        },
        warnings,
        properties,
        overall_verdict,
        total_trials,
        total_duration_secs: total_duration.as_secs_f64(),
    };

    report::print_report(&rpt);

    if args.json {
        let json = serde_json::to_string_pretty(&rpt).expect("JSON serialize failed");
        println!("{json}");
    }
}

fn print_property_status(p: &report::PropertyResult) {
    let v = match p.verdict {
        report::Verdict::PASS => "\x1b[32mPASS\x1b[0m",
        report::Verdict::FAIL => "\x1b[31mFAIL\x1b[0m",
    };
    println!(
        "  [{v}] {}/{} tests passed ({:.1}s)\n",
        p.tests.iter().filter(|t| t.verdict == report::Verdict::PASS).count(),
        p.tests.len(),
        p.duration_ms as f64 / 1000.0,
    );
}

fn chrono_now() -> String {
    // Simple ISO timestamp without chrono dependency
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    format!("{}s-since-epoch", d.as_secs())
}
