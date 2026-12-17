use serde::{Deserialize, Serialize};

/// A blob submitted by a sequencer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Blob {
    pub sequencer_id: String,
    pub data: String, // plaintext or ciphertext hex
    pub received_at: u64,
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default)]
    pub nonce_hex: Option<String>,
    #[serde(default)]
    pub commitment_hex: Option<String>, // SHA256(plaintext) — proves content was fixed at submission
    #[serde(default)]
    pub tlock_ciphertext_hex: Option<String>, // tlock-encrypted file key (IBE ciphertext)
    #[serde(default)]
    pub tlock_round: Option<u64>, // target drand round for auto-decrypt
    #[serde(default)]
    pub tlock_decrypted: Option<bool>, // true once auto-decrypted by drand beacon
}

/// Record of a completed proof step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepRecord {
    pub step_number: usize,
    pub vdf_x: String,
    pub vdf_y: String,
    pub merkle_root: String,
    pub blobs: Vec<Blob>,
    pub created_at: u64,
    // Data availability fields (Option for backward compat)
    #[serde(default)]
    pub da_chunk_root: Option<String>,
    #[serde(default)]
    pub da_total_chunks: Option<usize>,
    #[serde(default)]
    pub da_data_chunks: Option<usize>,
    #[serde(default)]
    pub da_original_len: Option<usize>,
    #[serde(default)]
    pub kzg_commitment_hex: Option<String>,
    #[serde(default)]
    pub kzg_vk_hex: Option<String>,
    /// Node that produced this step (PeerId as base58). None before P2P.
    #[serde(default)]
    pub node_id: Option<String>,
}

// -- Gossip message types --

/// Messages exchanged over the P2P gossip network.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum GossipMessage {
    NewBlob(GossipBlob),
    NewStep(GossipStep),
}

/// A blob gossiped to peers for inclusion in their chains.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GossipBlob {
    pub blob_hash: String,
    pub blob: Blob,
    pub origin_node: String,
}

/// A completed VDF step gossiped from a peer's chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GossipStep {
    pub step: StepRecord,
    pub chain_genesis: u64,
    pub prev_vdf_x: String,
    pub prev_vdf_y: String,
    #[serde(default = "default_iters_per_step")]
    pub iters_per_step: usize,
}

/// Asks a peer for steps of its own chain, starting at `from_step`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepsRequest {
    pub from_step: usize,
}

/// Consecutive steps of the responding peer's chain. May hold fewer than requested;
/// `height` is the chain's full length.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepsResponse {
    pub chain_genesis: u64,
    pub iters_per_step: usize,
    pub height: usize,
    pub steps: Vec<StepRecord>,
}

fn default_iters_per_step() -> usize {
    1024
}

// -- Settlement response types --

/// Status of a single blob across all known chains.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobSettlementStatus {
    pub blob_hash: String,
    pub sequencer_id: String,
    pub appearances: Vec<(String, usize)>,
    pub global_position: Option<usize>,
    pub settled: bool,
}

/// Global settlement view across all chains.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettlementStatusResponse {
    pub local_node_id: String,
    pub local_chain_height: usize,
    pub known_chains: Vec<ChainSummary>,
    pub settled_blob_count: usize,
    pub pending_blob_count: usize,
    pub settlement_delay_k: usize,
    pub recent_settled: Vec<BlobSettlementStatus>,
}

/// Summary of a known chain (local or remote).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainSummary {
    pub node_id: String,
    pub node_name: Option<String>,
    pub genesis_timestamp: u64,
    pub latest_step: usize,
    pub total_blobs: usize,
    pub is_local: bool,
}

/// P2P network status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pStatusResponse {
    pub node_id: String,
    pub node_name: String,
    pub connected_peers: usize,
    pub known_chains: usize,
    pub gossip_blobs_sent: u64,
    pub gossip_blobs_received: u64,
    pub gossip_steps_sent: u64,
    pub gossip_steps_received: u64,
}

// -- API request/response types --

#[derive(Debug, Deserialize)]
pub struct BlobSubmission {
    pub sequencer_id: String,
    pub data: String,
}

#[derive(Debug, Serialize)]
pub struct BlobResponse {
    pub blob_hash: String,
    pub queue_position: usize,
}

#[derive(Debug, Serialize)]
pub struct StatusResponse {
    pub current_step: usize,
    pub pending_blobs: usize,
    pub latest_merkle_root: String,
    pub total_blobs_committed: usize,
    pub chain_age_seconds: u64,
    pub genesis_timestamp: u64,
    pub latest_step_timestamp: u64,
    pub vdf_iterations_total: u64,
}

#[derive(Debug, Serialize)]
pub struct StepResponse {
    pub step: StepRecord,
    pub proof_available: bool,
}

#[derive(Debug, Serialize)]
pub struct VerifyResponse {
    pub valid: bool,
    pub steps_verified: usize,
    pub message: String,
}

#[derive(Debug, Deserialize)]
pub struct EncryptedBlobSubmission {
    pub sequencer_id: String,
    pub ciphertext_hex: String,
    pub nonce_hex: String,
    pub commitment_hex: String, // SHA256(plaintext)
}

#[derive(Debug, Deserialize)]
pub struct TimelockBlobSubmission {
    pub sequencer_id: String,
    pub ciphertext_hex: String,         // AES-GCM encrypted data
    pub nonce_hex: String,              // AES nonce
    pub commitment_hex: String,         // SHA256(plaintext)
    pub tlock_ciphertext_hex: String,   // tlock-encrypted file key
    pub tlock_round: u64,               // target drand round
}

#[derive(Debug, Deserialize)]
pub struct RevealRequest {
    pub step_number: usize,
    pub blob_index: usize,
    pub key_hex: String,
}

#[derive(Debug, Serialize)]
pub struct RevealResponse {
    pub valid: bool,
    pub plaintext: Option<String>,
    pub message: String,
}

#[derive(Debug, Serialize)]
pub struct ChunkResponse {
    pub step_number: usize,
    pub chunk_index: usize,
    pub total_chunks: usize,
    pub data_hex: String,
    pub merkle_proof: MerkleProofResponse,
    pub chunk_merkle_root: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kzg_proof_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kzg_eval_point_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kzg_commitment_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kzg_vk_hex: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct MerkleProofResponse {
    pub leaf_index: usize,
    pub siblings_hex: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ProofExport {
    pub step_count: usize,
    pub genesis_timestamp: u64,
    pub compressed_proof_hex: String,
    pub verifier_key_hex: String,
    pub proof_size_bytes: usize,
    pub vk_size_bytes: usize,
}
