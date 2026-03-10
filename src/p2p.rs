use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use libp2p::{
    gossipsub, identify, mdns, noise,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, SwarmBuilder,
};
use tokio::sync::{mpsc, Mutex};
use tracing::{info, warn};

use crate::types::{GossipBlob, GossipMessage, GossipStep};

const BLOB_TOPIC: &str = "/vdf/blobs/v1";
const STEP_TOPIC: &str = "/vdf/steps/v1";

pub struct P2pConfig {
    pub listen_port: u16,
    pub bootstrap_peers: Vec<String>,
    pub node_name: String,
    pub keypair_path: String,
}

pub enum P2pCommand {
    GossipBlob(GossipBlob),
    GossipStep(GossipStep),
}

pub enum P2pEvent {
    ReceivedBlob(GossipBlob, String),   // (blob, source_peer_id_base58)
    ReceivedStep(GossipStep, String),   // (step, source_peer_id_base58)
    PeerConnected(PeerId),
    PeerDisconnected(PeerId),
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

/// Spawn the P2P gossip network. Returns (command_sender, event_receiver, peer_id_string).
pub async fn spawn_p2p(
    config: P2pConfig,
    stats: Arc<Mutex<P2pStats>>,
) -> Result<(mpsc::Sender<P2pCommand>, mpsc::Receiver<P2pEvent>, String), String> {
    let keypair = load_or_generate_keypair(&config.keypair_path);
    let peer_id = PeerId::from(keypair.public());
    let peer_id_str = peer_id.to_base58();

    info!(peer_id = %peer_id_str, name = %config.node_name, "Starting P2P node");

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
                "/vdf-timestamper/1.0.0".to_string(),
                key.public(),
            ));

            Ok(VdfBehaviour {
                gossipsub,
                mdns,
                identify,
            })
        })
        .map_err(|e| format!("behaviour: {e}"))?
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

    tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(cmd) = cmd_rx.recv() => {
                    match cmd {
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
                            let source = match message.source {
                                Some(pid) => pid.to_base58(),
                                None => {
                                    warn!("Gossip message without source, rejecting");
                                    continue;
                                }
                            };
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
                                            P2pEvent::ReceivedStep(step, source),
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
                                let mut s = stats.lock().await;
                                s.connected_peers += 1;
                                crate::metrics::P2P_PEERS_CONNECTED.set(
                                    s.connected_peers as i64,
                                );
                                drop(s);
                                let _ = evt_tx.send(P2pEvent::PeerConnected(peer_id)).await;
                            }
                        }
                        SwarmEvent::Behaviour(VdfBehaviourEvent::Mdns(
                            mdns::Event::Expired(peers),
                        )) => {
                            for (peer_id, _) in peers {
                                info!(peer = %peer_id, "mDNS peer expired");
                                swarm.behaviour_mut().gossipsub.remove_explicit_peer(&peer_id);
                                let mut s = stats.lock().await;
                                s.connected_peers = s.connected_peers.saturating_sub(1);
                                crate::metrics::P2P_PEERS_CONNECTED.set(
                                    s.connected_peers as i64,
                                );
                                drop(s);
                                let _ = evt_tx.send(
                                    P2pEvent::PeerDisconnected(peer_id),
                                ).await;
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
