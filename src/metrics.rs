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

// -- P2P metrics --

pub static P2P_PEERS_CONNECTED: LazyLock<IntGauge> = LazyLock::new(|| {
    register_int_gauge!("p2p_peers_connected", "Number of connected P2P peers").unwrap()
});

pub static P2P_BLOBS_GOSSIPED: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "p2p_blobs_gossiped_total",
        "Total blobs gossiped to peers"
    )
    .unwrap()
});

pub static P2P_BLOBS_RECEIVED: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "p2p_blobs_received_total",
        "Total blobs received from peers"
    )
    .unwrap()
});

pub static P2P_STEPS_GOSSIPED: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "p2p_steps_gossiped_total",
        "Total VDF steps gossiped to peers"
    )
    .unwrap()
});

pub static P2P_STEPS_RECEIVED: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "p2p_steps_received_total",
        "Total VDF steps received from peers"
    )
    .unwrap()
});

pub static HTTP_CONNECTIONS_REJECTED: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "http_connections_rejected_total",
        "HTTP connections closed because their address had too many open"
    )
    .unwrap()
});

pub static P2P_STEPS_SYNCED: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "p2p_steps_synced_total",
        "Total VDF steps fetched from peers during catch-up"
    )
    .unwrap()
});

pub static REMOTE_CHAINS_KNOWN: LazyLock<IntGauge> = LazyLock::new(|| {
    register_int_gauge!("remote_chains_known", "Number of known remote VDF chains").unwrap()
});

pub static BLOBS_SETTLED: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "blobs_settled_total",
        "Total blobs settled across all chains"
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
