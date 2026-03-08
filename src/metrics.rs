use std::sync::LazyLock;

use prometheus::{
    self, register_histogram, register_int_counter, register_int_gauge, Encoder, Histogram,
    IntCounter, IntGauge, TextEncoder,
};

pub static VDF_STEP_DURATION: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram!("vdf_step_duration_seconds", "Duration of a single VDF proof step").unwrap()
});

pub static BLOB_QUEUE_LENGTH: LazyLock<IntGauge> = LazyLock::new(|| {
    register_int_gauge!("blob_queue_length", "Number of blobs waiting in the queue").unwrap()
});

pub static STEPS_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!("vdf_steps_total", "Total VDF steps completed").unwrap()
});

pub static BLOBS_COMMITTED: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!("blobs_committed_total", "Total blobs committed to the chain").unwrap()
});

pub static DA_CHUNKS_ENCODED: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "da_chunks_encoded_total",
        "Total erasure-coded DA chunks produced"
    )
    .unwrap()
});

pub static PROOF_VERIFY_FAILURES: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "proof_verification_failures_total",
        "Total proof verification failures"
    )
    .unwrap()
});

pub fn encode_metrics() -> String {
    let encoder = TextEncoder::new();
    let metric_families = prometheus::gather();
    let mut buffer = Vec::new();
    encoder.encode(&metric_families, &mut buffer).unwrap();
    String::from_utf8(buffer).unwrap()
}
