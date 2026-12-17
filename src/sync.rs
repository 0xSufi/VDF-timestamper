//! Catch-up: fetch the steps we're missing from connected peers' chains.
//!
//! Gossip only delivers steps as they happen, so a node that joins late, restarts, or
//! misses a message needs to ask for the rest. Each node serves only its own chain: steps
//! aren't signed, so the authenticated connection to their producer is what proves
//! where they came from.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use libp2p::{request_response::ResponseChannel, PeerId};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::api::AppState;
use crate::p2p::P2pCommand;
use crate::types::{StepRecord, StepsResponse};
use crate::{merkle, metrics, prover};

/// Acceptable iters_per_step range for remote steps.
/// Peers outside this range are rejected to prevent:
///   - Fast-forward attacks (iters too low → trivial delay)
///   - CPU DoS (iters too high → verification takes too long)
pub const MIN_ITERS_PER_STEP: usize = 512;
pub const MAX_ITERS_PER_STEP: usize = 8192;

/// How often to ask every connected peer for steps we don't have.
const SYNC_INTERVAL: Duration = Duration::from_secs(30);
/// Most steps in one response.
const MAX_RESPONSE_STEPS: usize = 256;
/// Most serialized step data in one response. libp2p's JSON codec caps the message at 10 MB.
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Most requests served to one peer per minute.
const REQUESTS_PER_MINUTE: usize = 240;

pub enum SyncEvent {
    Connected(PeerId),
    Disconnected(PeerId),
    /// A gossiped step showed that we're missing earlier ones from this peer.
    Behind(PeerId),
    /// A peer wants steps from our chain.
    Request {
        peer: PeerId,
        from_step: usize,
        channel: ResponseChannel<StepsResponse>,
    },
    Response {
        peer: PeerId,
        response: StepsResponse,
    },
    RequestFailed(PeerId),
    /// A response has been applied. `more` is true if the peer has further steps.
    Applied {
        peer: PeerId,
        more: bool,
    },
}

/// Drives catch-up with all connected peers.
///
/// The P2P task waits on this loop's channel, so this loop must never wait on the P2P
/// task: requests use `try_send` and are retried on the next interval if dropped.
pub async fn sync_loop(
    state: Arc<AppState>,
    cmd_tx: mpsc::Sender<P2pCommand>,
    sync_tx: mpsc::Sender<SyncEvent>,
    mut sync_rx: mpsc::Receiver<SyncEvent>,
) {
    // Fixed for the lifetime of the process
    let (genesis, iters) = {
        let prover = state.prover.lock().await;
        (prover.genesis_timestamp, prover.iters)
    };
    let mut connected: HashSet<PeerId> = HashSet::new();
    // Peers with a request or an unapplied response outstanding
    let mut busy: HashSet<PeerId> = HashSet::new();
    let mut served: HashMap<PeerId, (Instant, usize)> = HashMap::new();
    let mut tick = tokio::time::interval(SYNC_INTERVAL);

    loop {
        let event = tokio::select! {
            _ = tick.tick() => None,
            event = sync_rx.recv() => match event {
                Some(event) => Some(event),
                None => return,
            },
        };

        let ask: Vec<PeerId> = match event {
            None => {
                served.retain(|_, (since, _)| since.elapsed() < Duration::from_secs(60));
                connected.iter().copied().collect()
            }
            Some(SyncEvent::Connected(peer)) => {
                connected.insert(peer);
                vec![peer]
            }
            Some(SyncEvent::Disconnected(peer)) => {
                connected.remove(&peer);
                vec![]
            }
            Some(SyncEvent::Behind(peer)) => vec![peer],
            Some(SyncEvent::RequestFailed(peer)) => {
                busy.remove(&peer);
                vec![]
            }
            Some(SyncEvent::Applied { peer, more }) => {
                busy.remove(&peer);
                if more {
                    vec![peer]
                } else {
                    vec![]
                }
            }
            Some(SyncEvent::Response { peer, response }) => {
                let (state, sync_tx) = (state.clone(), sync_tx.clone());
                tokio::spawn(async move {
                    let result =
                        tokio::task::spawn_blocking(move || apply_response(&state, peer, response))
                            .await
                            .unwrap_or_else(|e| Err(format!("sync task crashed: {e}")));
                    let more = result.unwrap_or_else(|e| {
                        warn!(peer = %peer, error = %e, "Catch-up stopped");
                        false
                    });
                    let _ = sync_tx.send(SyncEvent::Applied { peer, more }).await;
                });
                vec![]
            }
            Some(SyncEvent::Request {
                peer,
                from_step,
                channel,
            }) => {
                let (since, count) = served.entry(peer).or_insert((Instant::now(), 0));
                if since.elapsed() >= Duration::from_secs(60) {
                    (*since, *count) = (Instant::now(), 0);
                }
                *count += 1;
                if *count > REQUESTS_PER_MINUTE {
                    // Dropping the channel fails the request on the peer's side
                    warn!(peer = %peer, "Peer step request limit exceeded, dropping");
                    continue;
                }
                let (state, cmd_tx) = (state.clone(), cmd_tx.clone());
                tokio::spawn(async move {
                    let response = tokio::task::spawn_blocking(move || {
                        let records = state.step_records.blocking_lock();
                        build_response(&records, from_step, &state.node_id, genesis, iters)
                    })
                    .await;
                    if let Ok(response) = response {
                        let _ = cmd_tx
                            .send(P2pCommand::RespondSteps { channel, response })
                            .await;
                    }
                });
                vec![]
            }
        };

        for peer in ask {
            if busy.contains(&peer) {
                continue;
            }
            let from_step = state.settlement.lock().await.tip(&peer.to_base58()).height;
            if cmd_tx
                .try_send(P2pCommand::RequestSteps { peer, from_step })
                .is_ok()
            {
                busy.insert(peer);
            }
        }
    }
}

/// Steps of our own chain starting at `from_step`, as many as fit in one response.
fn build_response(
    records: &[StepRecord],
    from_step: usize,
    node_id: &str,
    chain_genesis: u64,
    iters_per_step: usize,
) -> StepsResponse {
    let mut steps = Vec::new();
    let mut bytes = 0;
    for record in records.iter().skip(from_step).take(MAX_RESPONSE_STEPS) {
        bytes += serde_json::to_vec(record).map_or(usize::MAX / 2, |b| b.len());
        if bytes > MAX_RESPONSE_BYTES {
            if steps.is_empty() {
                warn!(
                    step = record.step_number,
                    "Step is too large to send, peers can't catch up past it"
                );
            }
            break;
        }
        let mut step = record.clone();
        // Steps made before P2P was enabled carry a placeholder id
        step.node_id = Some(node_id.to_string());
        steps.push(step);
    }
    StepsResponse {
        chain_genesis,
        iters_per_step,
        height: records.len(),
        steps,
    }
}

/// Verify a peer's response and add its steps to our copy of the peer's chain.
/// Returns whether the peer has more steps to fetch.
fn apply_response(
    state: &AppState,
    peer: PeerId,
    response: StepsResponse,
) -> Result<bool, String> {
    let StepsResponse {
        chain_genesis,
        iters_per_step,
        height,
        steps,
    } = response;
    if steps.is_empty() {
        return Ok(false);
    }
    if steps.len() > MAX_RESPONSE_STEPS {
        return Err(format!("response has {} steps", steps.len()));
    }

    let node_id = peer.to_base58();
    let tip = {
        let settlement = state.settlement.blocking_lock();
        settlement.check_chain(&node_id, chain_genesis, iters_per_step)?;
        settlement.tip(&node_id)
    };
    let (verified, failure) = verify_steps(&node_id, iters_per_step, tip, steps);

    // Keep what was valid even if a later step wasn't
    let mut added = Vec::new();
    let new_height = {
        let mut settlement = state.settlement.blocking_lock();
        for step in verified {
            // Gossip may have delivered some of these in the meantime
            if step.step_number < settlement.tip(&node_id).height {
                continue;
            }
            settlement.append_step(&node_id, chain_genesis, iters_per_step, step.clone())?;
            added.push(step);
        }
        metrics::REMOTE_CHAINS_KNOWN.set(settlement.remote_chains.len() as i64);
        settlement.tip(&node_id).height
    };
    if !added.is_empty() {
        state
            .data
            .save_remote_steps(&node_id, chain_genesis, iters_per_step, &added)
            .map_err(|e| format!("save steps: {e}"))?;
        metrics::P2P_STEPS_SYNCED.inc_by(added.len() as u64);
        info!(peer = %peer, added = added.len(), height = new_height, peer_height = height, "Caught up on steps");
    } else {
        debug!(peer = %peer, height = new_height, "No new steps in response");
    }
    match failure {
        Some(e) => Err(e),
        None => Ok(!added.is_empty() && height > new_height),
    }
}

/// The end of a chain: its length, and the VDF output the next step must start from.
#[derive(Debug, Clone, PartialEq)]
pub struct ChainTip {
    pub height: usize,
    pub vdf_x: String,
    pub vdf_y: String,
}

impl ChainTip {
    /// The state every chain starts from.
    pub fn genesis() -> Self {
        let (vdf_x, vdf_y) = prover::genesis_output();
        ChainTip {
            height: 0,
            vdf_x,
            vdf_y,
        }
    }

    pub fn after(step: &StepRecord) -> Self {
        ChainTip {
            height: step.step_number + 1,
            vdf_x: step.vdf_x.clone(),
            vdf_y: step.vdf_y.clone(),
        }
    }
}

/// Check that a remote step correctly extends `tip`. Re-runs the VDF, so it's CPU-heavy.
pub fn verify_step(
    node_id: &str,
    iters_per_step: usize,
    tip: &ChainTip,
    step: &StepRecord,
) -> Result<(), String> {
    if step.node_id.as_deref() != Some(node_id) {
        return Err(format!("step claims to be from {:?}", step.node_id));
    }
    if step.step_number != tip.height {
        return Err(format!(
            "expected step {}, got {}",
            tip.height, step.step_number
        ));
    }
    if !(MIN_ITERS_PER_STEP..=MAX_ITERS_PER_STEP).contains(&iters_per_step) {
        return Err(format!(
            "iters_per_step {iters_per_step} outside {MIN_ITERS_PER_STEP}..={MAX_ITERS_PER_STEP}"
        ));
    }
    let mut leaves: Vec<[u8; 32]> = step
        .blobs
        .iter()
        .map(|b| merkle::sha256(b.data.as_bytes()))
        .collect();
    if hex::encode(merkle::merkle_root(&mut leaves)) != step.merkle_root {
        return Err("merkle root doesn't match the step's blobs".into());
    }
    prover::verify_vdf_step(
        &tip.vdf_x,
        &tip.vdf_y,
        &step.merkle_root,
        iters_per_step,
        &step.vdf_x,
        &step.vdf_y,
    )
}

/// Verify consecutive steps from `tip`, skipping any we already have. Returns the valid
/// prefix, and the reason it ended early if a step was invalid.
pub fn verify_steps(
    node_id: &str,
    iters_per_step: usize,
    mut tip: ChainTip,
    steps: Vec<StepRecord>,
) -> (Vec<StepRecord>, Option<String>) {
    let mut verified = Vec::new();
    for step in steps {
        if step.step_number < tip.height {
            continue;
        }
        if let Err(e) = verify_step(node_id, iters_per_step, &tip, &step) {
            return (verified, Some(format!("step {}: {e}", step.step_number)));
        }
        tip = ChainTip::after(&step);
        verified.push(step);
    }
    (verified, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::VdfIteration;
    use crate::prover::{bytes_to_field, field_to_hex, hex_to_field, G1};
    use crate::types::Blob;

    const ITERS: usize = MIN_ITERS_PER_STEP;

    /// A valid chain for node "a" with one blob per step.
    fn chain(len: usize, blob_bytes: usize) -> Vec<StepRecord> {
        let mut tip = ChainTip::genesis();
        (0..len)
            .map(|i| {
                let data = format!("{i}-{}", "x".repeat(blob_bytes));
                let root = merkle::sha256(data.as_bytes());
                let (x, y) = (
                    hex_to_field(&tip.vdf_x).unwrap(),
                    hex_to_field(&tip.vdf_y).unwrap(),
                );
                let (_, seq) = VdfIteration::<G1>::compute(ITERS, &x, &y, &bytes_to_field(&root));
                let last = seq.last().unwrap();
                let step = StepRecord {
                    step_number: i,
                    vdf_x: field_to_hex(&last.x_i_plus_1),
                    vdf_y: field_to_hex(&last.y_i_plus_1),
                    merkle_root: hex::encode(root),
                    blobs: vec![Blob {
                        sequencer_id: "s".into(),
                        data,
                        received_at: 0,
                        encrypted: false,
                        nonce_hex: None,
                        commitment_hex: None,
                        tlock_ciphertext_hex: None,
                        tlock_round: None,
                        tlock_decrypted: None,
                    }],
                    created_at: 0,
                    da_chunk_root: None,
                    da_total_chunks: None,
                    da_data_chunks: None,
                    da_original_len: None,
                    kzg_commitment_hex: None,
                    kzg_vk_hex: None,
                    node_id: Some("a".into()),
                };
                tip = ChainTip::after(&step);
                step
            })
            .collect()
    }

    #[test]
    fn verifies_from_genesis_and_from_a_later_tip() {
        let steps = chain(4, 1);
        let (ok, err) = verify_steps("a", ITERS, ChainTip::genesis(), steps.clone());
        assert_eq!((ok.len(), err), (4, None));

        // Already have steps 0 and 1: they're skipped, not re-added
        let (ok, err) = verify_steps("a", ITERS, ChainTip::after(&steps[1]), steps);
        assert_eq!((ok.len(), ok[0].step_number, err), (2, 2, None));
    }

    #[test]
    fn rejects_invalid_steps_but_keeps_the_valid_prefix() {
        let good = chain(4, 1);
        let check = |steps: Vec<StepRecord>, iters| {
            let (ok, err) = verify_steps("a", iters, ChainTip::genesis(), steps);
            (ok.len(), err.unwrap())
        };

        let mut s = good.clone();
        s[2].blobs[0].data = "changed".into();
        let (n, e) = check(s, ITERS);
        assert!(n == 2 && e.contains("merkle root"), "{n} {e}");

        let mut s = good.clone();
        s[2].vdf_x = s[1].vdf_x.clone();
        let (n, e) = check(s, ITERS);
        assert!(n == 2 && e.contains("VDF output mismatch"), "{n} {e}");

        let mut s = good.clone();
        s.remove(1);
        let (n, e) = check(s, ITERS);
        assert!(n == 1 && e.contains("expected step 1"), "{n} {e}");

        let mut s = good.clone();
        s[0].node_id = Some("b".into());
        assert_eq!(check(s, ITERS).0, 0);

        // A chain that doesn't start from genesis
        let mut s = good[1..].to_vec();
        s.iter_mut().for_each(|s| s.step_number -= 1);
        assert_eq!(check(s, ITERS).0, 0);

        assert_eq!(check(good, ITERS - 1).0, 0);
    }

    #[test]
    fn responses_are_limited_and_resumable() {
        let mut step = chain(1, 1).remove(0);
        step.node_id = Some("local".into());
        let records: Vec<StepRecord> = (0..MAX_RESPONSE_STEPS + 10)
            .map(|i| StepRecord {
                step_number: i,
                ..step.clone()
            })
            .collect();
        let r = build_response(&records, 0, "a", 7, ITERS);
        assert_eq!((r.steps.len(), r.height), (MAX_RESPONSE_STEPS, records.len()));
        assert_eq!(r.steps[0].node_id.as_deref(), Some("a"));
        let r = build_response(&records, MAX_RESPONSE_STEPS, "a", 7, ITERS);
        assert_eq!((r.steps.len(), r.steps[0].step_number), (10, MAX_RESPONSE_STEPS));
        assert!(build_response(&records, 10_000, "a", 7, ITERS).steps.is_empty());

        // Three 3 MB steps: only two fit
        step.blobs[0].data = "x".repeat(3 * 1024 * 1024);
        let r = build_response(&vec![step; 3], 0, "a", 7, ITERS);
        assert_eq!((r.steps.len(), r.height), (2, 3));
    }
}
