use std::collections::{HashMap, HashSet};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use libp2p::{
    connection_limits::{self, ConnectionLimits},
    core::ConnectedPoint,
    gossipsub, identify, mdns,
    multiaddr::Protocol,
    noise,
    request_response::{self, ProtocolSupport, ResponseChannel},
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, SwarmBuilder,
};
use tokio::sync::{mpsc, Mutex};
use tracing::{debug, info, warn};

use crate::sync::SyncEvent;
use crate::types::{GossipBlob, GossipMessage, GossipStep, StepsRequest, StepsResponse};

const BLOB_TOPIC: &str = "/vdf/blobs/v1";
const STEP_TOPIC: &str = "/vdf/steps/v1";
const STEPS_PROTOCOL: StreamProtocol = StreamProtocol::new("/vdf-timestamper/steps/1");

/// Sent through identify. Other libp2p software, such as IPFS, can connect through mDNS;
/// this tells our peers apart.
const IDENTIFY_PROTOCOL: &str = "/vdf-timestamper/1.0.0";

/// How long a request for a peer's steps may take.
const STEPS_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// How often to redial bootstrap peers we aren't connected to.
const REDIAL_INTERVAL: Duration = Duration::from_secs(30);
/// Close connections unused for this long. Longer than the catch-up interval, so peers
/// outside the gossip mesh stay connected.
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

pub struct P2pConfig {
    pub listen_port: u16,
    pub bootstrap_peers: Vec<String>,
    pub node_name: String,
    pub keypair_path: String,
    /// Most incoming connections to hold.
    pub max_connections: usize,
}

pub enum P2pCommand {
    GossipBlob(GossipBlob),
    GossipStep(GossipStep),
    RequestSteps {
        peer: PeerId,
        from_step: usize,
    },
    RespondSteps {
        channel: ResponseChannel<StepsResponse>,
        response: StepsResponse,
    },
}

pub enum P2pEvent {
    ReceivedBlob(GossipBlob, String),   // (blob, source_peer_id_base58)
    ReceivedStep(GossipStep, PeerId),   // (step, source peer)
}

#[derive(Debug, Default)]
pub struct P2pStats {
    pub connected_peers: usize,
    pub blobs_sent: u64,
    pub blobs_received: u64,
    pub steps_sent: u64,
    pub steps_received: u64,
}

#[derive(NetworkBehaviour)]
struct VdfBehaviour {
    gossipsub: gossipsub::Behaviour,
    mdns: mdns::tokio::Behaviour,
    identify: identify::Behaviour,
    steps: request_response::json::Behaviour<StepsRequest, StepsResponse>,
    limits: connection_limits::Behaviour,
}

fn load_or_generate_keypair(path: &str) -> libp2p::identity::Keypair {
    if let Ok(mut bytes) = std::fs::read(path) {
        if bytes.len() == 64 {
            if let Ok(ed_kp) = libp2p::identity::ed25519::Keypair::try_from_bytes(&mut bytes) {
                return libp2p::identity::Keypair::from(ed_kp);
            }
        }
    }
    let kp = libp2p::identity::Keypair::generate_ed25519();
    if let Ok(ed_kp) = kp.clone().try_into_ed25519() {
        let _ = std::fs::write(path, ed_kp.to_bytes());
        // Restrict key file to owner-only access
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
    }
    kp
}

/// A multiaddr without its trailing peer id, for comparing addresses.
fn without_peer_id(addr: &Multiaddr) -> Multiaddr {
    addr.iter()
        .filter(|p| !matches!(p, Protocol::P2p(_)))
        .collect()
}

/// Spawn the P2P network. Connection changes and catch-up messages go to `sync_tx`.
/// Returns (command_sender, event_receiver, peer_id_string).
pub async fn spawn_p2p(
    config: P2pConfig,
    stats: Arc<Mutex<P2pStats>>,
    sync_tx: mpsc::Sender<SyncEvent>,
) -> Result<(mpsc::Sender<P2pCommand>, mpsc::Receiver<P2pEvent>, String), String> {
    let keypair = load_or_generate_keypair(&config.keypair_path);
    let peer_id = PeerId::from(keypair.public());
    let peer_id_str = peer_id.to_base58();

    info!(peer_id = %peer_id_str, name = %config.node_name, "Starting P2P node");

    let max_connections = config.max_connections as u32;
    let mut swarm = SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .map_err(|e| format!("tcp transport: {e}"))?
        .with_behaviour(|key| {
            let gossipsub_config = gossipsub::ConfigBuilder::default()
                .max_transmit_size(256 * 1024)
                .heartbeat_interval(Duration::from_secs(1))
                .validation_mode(gossipsub::ValidationMode::Strict)
                .build()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;

            let gossipsub = gossipsub::Behaviour::new(
                gossipsub::MessageAuthenticity::Signed(key.clone()),
                gossipsub_config,
            )
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;

            let mdns = mdns::tokio::Behaviour::new(
                mdns::Config::default(),
                key.public().to_peer_id(),
            )?;

            let identify = identify::Behaviour::new(identify::Config::new(
                IDENTIFY_PROTOCOL.to_string(),
                key.public(),
            ));

            let steps = request_response::json::Behaviour::new(
                [(STEPS_PROTOCOL, ProtocolSupport::Full)],
                request_response::Config::default().with_request_timeout(STEPS_REQUEST_TIMEOUT),
            );

            // Only incoming ones, so a flood can't stop us from dialing our own peers.
            // Pending ones hold a file too, so they come out of the same budget.
            let pending = (max_connections / 4).max(1);
            let limits = connection_limits::Behaviour::new(
                ConnectionLimits::default()
                    .with_max_pending_incoming(Some(pending))
                    .with_max_established_incoming(Some((max_connections - pending).max(1))),
            );

            Ok(VdfBehaviour {
                gossipsub,
                mdns,
                identify,
                steps,
                limits,
            })
        })
        .map_err(|e| format!("behaviour: {e}"))?
        .with_swarm_config(|c| c.with_idle_connection_timeout(IDLE_TIMEOUT))
        .build();

    // Subscribe to topics
    let blob_topic = gossipsub::IdentTopic::new(BLOB_TOPIC);
    let step_topic = gossipsub::IdentTopic::new(STEP_TOPIC);
    swarm
        .behaviour_mut()
        .gossipsub
        .subscribe(&blob_topic)
        .map_err(|e| format!("subscribe blob: {e}"))?;
    swarm
        .behaviour_mut()
        .gossipsub
        .subscribe(&step_topic)
        .map_err(|e| format!("subscribe step: {e}"))?;

    // Listen
    let listen_addr: Multiaddr = format!("/ip4/0.0.0.0/tcp/{}", config.listen_port)
        .parse()
        .map_err(|e: libp2p::multiaddr::Error| format!("parse addr: {e}"))?;
    swarm
        .listen_on(listen_addr)
        .map_err(|e| format!("listen: {e}"))?;

    // Dial bootstrap peers
    for peer_addr in &config.bootstrap_peers {
        if let Ok(addr) = peer_addr.parse::<Multiaddr>() {
            if let Err(e) = swarm.dial(addr.clone()) {
                warn!(addr = %peer_addr, error = %e, "Failed to dial bootstrap peer");
            } else {
                info!(addr = %peer_addr, "Dialing bootstrap peer");
            }
        }
    }

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<P2pCommand>(256);
    let (evt_tx, evt_rx) = mpsc::channel::<P2pEvent>(256);

    let mut seen_blobs = lru::LruCache::<String, ()>::new(
        NonZeroUsize::new(100_000).unwrap(),
    );
    let mut seen_steps = lru::LruCache::<String, ()>::new(
        NonZeroUsize::new(100_000).unwrap(),
    );

    let bootstrap_addrs: Vec<Multiaddr> = config
        .bootstrap_peers
        .iter()
        .filter_map(|a| a.parse().ok())
        .collect();

    tokio::spawn(async move {
        // Connected peers running this software
        let mut peers: HashSet<PeerId> = HashSet::new();
        // Which peer answered at each bootstrap address
        let mut bootstrap_peers: HashMap<Multiaddr, PeerId> = HashMap::new();
        let mut redial = tokio::time::interval_at(
            tokio::time::Instant::now() + REDIAL_INTERVAL,
            REDIAL_INTERVAL,
        );
        loop {
            tokio::select! {
                _ = redial.tick() => {
                    for addr in &bootstrap_addrs {
                        let connected = bootstrap_peers
                            .get(&without_peer_id(addr))
                            .is_some_and(|peer| swarm.is_connected(peer));
                        if !connected {
                            debug!(addr = %addr, "Redialing bootstrap peer");
                            let _ = swarm.dial(addr.clone());
                        }
                    }
                }
                Some(cmd) = cmd_rx.recv() => {
                    match cmd {
                        P2pCommand::RequestSteps { peer, from_step } => {
                            swarm
                                .behaviour_mut()
                                .steps
                                .send_request(&peer, StepsRequest { from_step });
                        }
                        P2pCommand::RespondSteps { channel, response } => {
                            // Fails only if the peer has gone; it will ask again
                            let _ = swarm.behaviour_mut().steps.send_response(channel, response);
                        }
                        P2pCommand::GossipBlob(blob) => {
                            let msg = GossipMessage::NewBlob(blob);
                            if let Ok(bytes) = serde_json::to_vec(&msg) {
                                if let Err(e) = swarm.behaviour_mut().gossipsub.publish(
                                    blob_topic.clone(), bytes,
                                ) {
                                    warn!(error = %e, "Failed to publish blob");
                                } else {
                                    stats.lock().await.blobs_sent += 1;
                                    crate::metrics::P2P_BLOBS_GOSSIPED.inc();
                                }
                            }
                        }
                        P2pCommand::GossipStep(step) => {
                            let msg = GossipMessage::NewStep(step);
                            if let Ok(bytes) = serde_json::to_vec(&msg) {
                                let msg_size = bytes.len();
                                if let Err(e) = swarm.behaviour_mut().gossipsub.publish(
                                    step_topic.clone(), bytes,
                                ) {
                                    warn!(
                                        error = %e,
                                        size_bytes = msg_size,
                                        max_bytes = 256 * 1024,
                                        "Failed to publish step (message may exceed max_transmit_size)"
                                    );
                                } else {
                                    stats.lock().await.steps_sent += 1;
                                    crate::metrics::P2P_STEPS_GOSSIPED.inc();
                                }
                            }
                        }
                    }
                }
                event = swarm.select_next_some() => {
                    match event {
                        SwarmEvent::Behaviour(VdfBehaviourEvent::Gossipsub(
                            gossipsub::Event::Message { message, .. }
                        )) => {
                            // In Strict mode, source is the verified PeerId
                            // of the original publisher (not relayer)
                            let Some(source_peer) = message.source else {
                                warn!("Gossip message without source, rejecting");
                                continue;
                            };
                            let source = source_peer.to_base58();
                            if let Ok(gossip_msg) = serde_json::from_slice::<GossipMessage>(
                                &message.data,
                            ) {
                                match gossip_msg {
                                    GossipMessage::NewBlob(blob) => {
                                        if seen_blobs.put(blob.blob_hash.clone(), ()).is_none() {
                                            stats.lock().await.blobs_received += 1;
                                            crate::metrics::P2P_BLOBS_RECEIVED.inc();
                                            let _ = evt_tx.send(
                                                P2pEvent::ReceivedBlob(blob, source),
                                            ).await;
                                        }
                                    }
                                    GossipMessage::NewStep(step) => {
                                        // Dedup: skip if we've already seen this (node, step_number)
                                        let step_key = format!(
                                            "{}:{}",
                                            step.step.node_id.as_deref().unwrap_or(&source),
                                            step.step.step_number,
                                        );
                                        if seen_steps.put(step_key, ()).is_some() {
                                            continue;
                                        }
                                        stats.lock().await.steps_received += 1;
                                        crate::metrics::P2P_STEPS_RECEIVED.inc();
                                        let _ = evt_tx.send(
                                            P2pEvent::ReceivedStep(step, source_peer),
                                        ).await;
                                    }
                                }
                            }
                        }
                        SwarmEvent::Behaviour(VdfBehaviourEvent::Mdns(
                            mdns::Event::Discovered(peers),
                        )) => {
                            for (peer_id, addr) in peers {
                                info!(peer = %peer_id, addr = %addr, "mDNS discovered peer");
                                swarm.behaviour_mut().gossipsub.add_explicit_peer(&peer_id);
                            }
                        }
                        SwarmEvent::Behaviour(VdfBehaviourEvent::Mdns(
                            mdns::Event::Expired(peers),
                        )) => {
                            for (peer_id, _) in peers {
                                info!(peer = %peer_id, "mDNS peer expired");
                                swarm.behaviour_mut().gossipsub.remove_explicit_peer(&peer_id);
                            }
                        }
                        SwarmEvent::Behaviour(VdfBehaviourEvent::Steps(event)) => {
                            let event = match event {
                                request_response::Event::Message { peer, message } => match message {
                                    request_response::Message::Request { request, channel, .. } => {
                                        SyncEvent::Request {
                                            peer,
                                            from_step: request.from_step,
                                            channel,
                                        }
                                    }
                                    request_response::Message::Response { response, .. } => {
                                        SyncEvent::Response { peer, response }
                                    }
                                },
                                request_response::Event::OutboundFailure { peer, error, .. } => {
                                    debug!(peer = %peer, error = %error, "Step request failed");
                                    SyncEvent::RequestFailed(peer)
                                }
                                request_response::Event::InboundFailure { peer, error, .. } => {
                                    debug!(peer = %peer, error = %error, "Failed to answer step request");
                                    continue;
                                }
                                request_response::Event::ResponseSent { .. } => continue,
                            };
                            let _ = sync_tx.send(event).await;
                        }
                        SwarmEvent::ConnectionEstablished {
                            peer_id,
                            endpoint: ConnectedPoint::Dialer { address, .. },
                            ..
                        } => {
                            let address = without_peer_id(&address);
                            if bootstrap_addrs.iter().any(|a| without_peer_id(a) == address) {
                                bootstrap_peers.insert(address, peer_id);
                            }
                        }
                        SwarmEvent::Behaviour(VdfBehaviourEvent::Identify(
                            identify::Event::Received { peer_id, info, .. },
                        )) => {
                            if info.protocol_version == IDENTIFY_PROTOCOL
                                && swarm.is_connected(&peer_id)
                                && peers.insert(peer_id)
                            {
                                info!(peer = %peer_id, "Peer connected");
                                set_peer_count(&stats, peers.len()).await;
                                let _ = sync_tx.send(SyncEvent::Connected(peer_id)).await;
                            }
                        }
                        SwarmEvent::ConnectionClosed { peer_id, num_established: 0, .. } => {
                            if peers.remove(&peer_id) {
                                info!(peer = %peer_id, "Peer disconnected");
                                set_peer_count(&stats, peers.len()).await;
                                let _ = sync_tx.send(SyncEvent::Disconnected(peer_id)).await;
                            }
                        }
                        SwarmEvent::NewListenAddr { address, .. } => {
                            info!(addr = %address, "P2P listening on");
                        }
                        _ => {}
                    }
                }
            }
        }
    });

    Ok((cmd_tx, evt_rx, peer_id_str))
}

async fn set_peer_count(stats: &Mutex<P2pStats>, count: usize) {
    stats.lock().await.connected_peers = count;
    crate::metrics::P2P_PEERS_CONNECTED.set(count as i64);
}
