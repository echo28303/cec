//! Fixed-peer authenticated transport. No discovery, public routing or proof work
//! runs in the socket task. The application owns its bounded verification pool.
pub mod fixed;
use libp2p::{
    PeerId, Transport,
    core::{muxing::StreamMuxerBox, transport::Boxed, upgrade},
    identity, noise, tcp, yamux,
};

pub fn transport(key: &identity::Keypair) -> Result<Boxed<(PeerId, StreamMuxerBox)>, noise::Error> {
    Ok(
        tcp::tokio::Transport::new(tcp::Config::default().nodelay(true))
            .upgrade(upgrade::Version::V1Lazy)
            .authenticate(noise::Config::new(key)?)
            .multiplex(yamux::Config::default())
            .boxed(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt;
    use libp2p::{
        Swarm,
        swarm::{Config, SwarmEvent, dummy},
    };
    use std::time::Duration;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn native_noise_yamux_loopback_peer_identity() {
        let a = identity::Keypair::generate_ed25519();
        let b = identity::Keypair::generate_ed25519();
        let a_id = a.public().to_peer_id();
        let b_id = b.public().to_peer_id();
        let mut left = Swarm::new(
            transport(&a).unwrap(),
            dummy::Behaviour,
            a_id,
            Config::with_tokio_executor(),
        );
        let mut right = Swarm::new(
            transport(&b).unwrap(),
            dummy::Behaviour,
            b_id,
            Config::with_tokio_executor(),
        );
        left.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10),async {
            let mut address=None;
            while address.is_none() { if let SwarmEvent::NewListenAddr{address:a,..}=left.select_next_some().await {address=Some(a);} }
            right.dial(address.unwrap().with(libp2p::multiaddr::Protocol::P2p(a_id))).unwrap();
            let(mut l,mut r)=(false,false);
            while !l || !r {
                tokio::select! {
                    event=left.select_next_some()=>if let SwarmEvent::ConnectionEstablished{peer_id,..}=event {assert_eq!(peer_id,b_id);l=true;},
                    event=right.select_next_some()=>if let SwarmEvent::ConnectionEstablished{peer_id,..}=event {assert_eq!(peer_id,a_id);r=true;},
                }
            }
        }).await.unwrap();
        // Both swarms are dropped here; no daemon or external peer persists.
    }
}
