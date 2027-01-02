//! 两个加入方从发现目录拿到彼此地址，再用同一权威签发的票据直接完成 C1 握手。

use std::net::{TcpListener, TcpStream};
use std::thread;

use radionoise_c1::PeerLink;
use radionoise_core::AuthorityCore;
use radionoise_core::discovery::PeerDirectory;
use radionoise_core::mock::MockHost;
use radionoise_core::ticket::SessionKeys;
use radionoise_core::AuthorityConfig;
use radionoise_wire::PROTOCOL_VERSION;
use radionoise_wire::messages::{
    CapabilityBitmap, Channel, EntityId, HandoverPrepare, HandoverReady, Hello,
    HelloAck, LocalMetrics, ManifestResp, Message, NatType, Platform, PlayerId, RegionKey, RoomId,
    Signature,
    SessionTicket,
};

const ROOM: [u8; 16] = [7; 16];
const SEED: [u8; 32] = [0x5a; 32];
const NOW: u64 = 60_000;
const PEER_A: PlayerId = PlayerId([1; 16]);
const PEER_B: PlayerId = PlayerId([2; 16]);

fn config(player: PlayerId) -> AuthorityConfig {
    AuthorityConfig {
        world_format_version: 26,
        server_caps: CapabilityBitmap::HOST,
        ticket_caps: CapabilityBitmap::HOST.union(CapabilityBitmap::SEED),
        tick_rate: 20,
        pinned_score_rule: [0; 32],
        room_id: RoomId(ROOM),
        ticket_seed: Some(SEED),
        expected_longterm: None,
        player,
        manifest: ManifestResp {
            logic: Vec::new(),
            assets: Vec::new(),
            data: Vec::new(),
            removed: Vec::new(),
            sig: Signature([0; 64]),
        },
        leases: Vec::new(),
        subscribe_only: Vec::new(),
        tick_budget_ms: 50,
        lease_ttl_ms: 30_000,
        blobs: Vec::new(),
    }
}

fn hello(keys: &SessionKeys) -> Message {
    Message::Hello(Hello {
        protocol_version: PROTOCOL_VERSION,
        host_api_version: 0,
        content_schema_version: 1,
        world_format_version: 26,
        platform: Platform {
            os: "linux".into(),
            arch: "x86_64".into(),
        },
        cache_digest: [0; 32],
        caps: CapabilityBitmap::HOST,
        local_metrics: LocalMetrics {
            cpu_cores: 4,
            mem_mb: 8192,
            uplink_kbps: 50_000,
            nat_type: NatType::Open,
        },
        session_pubkey: keys.public_key(),
    })
}

fn open_authority(player: PlayerId, keys: &SessionKeys) -> (AuthorityCore, HelloAck) {
    let mut core = AuthorityCore::new(config(player));
    let mut host = MockHost::default();
    core.handle(&mut host, 1, hello(keys)).expect("hello");
    match host.take_sent().pop() {
        Some((Channel::Control, 1, Message::HelloAck(ack))) => {
            assert!(ack.accepted);
            (core, ack)
        }
        other => panic!("expected HELLO_ACK, got {other:?}"),
    }
}

fn ticket(ack: &HelloAck) -> SessionTicket {
    ack.session_ticket.clone()
}

fn prepare(entity: u8) -> HandoverPrepare {
    HandoverPrepare {
        entity: EntityId([entity; 16]),
        state: vec![entity; 16],
        from_epoch: 1,
        to_epoch: 2,
    }
}

#[test]
fn peers_exchange_endpoints_and_handshake_with_shared_authority_tickets() {
    let keys_a = SessionKeys::from_seed([1; 32]);
    let keys_b = SessionKeys::from_seed([2; 32]);
    let (_core_a, ack_a) = open_authority(PEER_A, &keys_a);
    let (_core_b, ack_b) = open_authority(PEER_B, &keys_b);

    // 每玩家人手一份 AuthorityCore 时，票据仍由同一把权威密钥签，房间也相同。
    assert_eq!(ack_a.authority_pubkey, ack_b.authority_pubkey);
    assert_eq!(ack_a.session_ticket.room_id, ack_b.session_ticket.room_id);

    let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
    let address = listener.local_addr().expect("address").to_string();

    // A 把自己的监听地址上报给目录，B 用空地址查询目录就能拿到 A。
    let mut directory = PeerDirectory::new();
    directory.announce(
        PEER_A,
        std::slice::from_ref(&address),
        vec![RegionKey { x: 0, z: 0 }],
        CapabilityBitmap::HOST,
        keys_a.public_key(),
        NOW,
    );
    let kept = directory.announce(
        PEER_B,
        &[],
        Vec::new(),
        CapabilityBitmap::HOST,
        keys_b.public_key(),
        NOW,
    );
    assert!(kept.is_empty());
    let peers = directory.list(PEER_B, NOW);
    assert_eq!(peers.len(), 1);
    let peer = peers[0].clone();
    assert_eq!(peer.player, PEER_A);
    assert_eq!(peer.endpoints, vec![address.clone()]);
    assert_eq!(peer.regions, vec![RegionKey { x: 0, z: 0 }]);
    assert_eq!(peer.session_pubkey, keys_a.public_key());

    let authority_pubkey = ack_a.authority_pubkey;
    let receiver = {
        let token_a = ticket(&ack_a);
        thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut link =
                PeerLink::accept(stream, keys_a, token_a, authority_pubkey, NOW).expect("accept");
            assert!(link.is_ready());
            assert_eq!(
                link.peer_session_pubkey(),
                Some(SessionKeys::from_seed([2; 32]).public_key())
            );
            assert_eq!(link.peer_ticket().map(|ticket| ticket.uuid), Some(PEER_B));
            assert_eq!(link.recv().expect("recv"), Message::HandoverPrepare(prepare(9)));
            link.send(&Message::HandoverReady(HandoverReady {
                entity: EntityId([9; 16]),
                to_epoch: 2,
            }))
            .expect("send");
        })
    };

    // B 拿目录里的地址拨过去；握手完成后对端身份与目录里的一致。
    let stream = TcpStream::connect(&peer.endpoints[0]).expect("connect");
    let mut link = PeerLink::connect(
        stream,
        keys_b,
        ticket(&ack_b),
        authority_pubkey,
        NOW,
    )
    .expect("connect");
    assert!(link.is_ready());
    assert_eq!(link.peer_session_pubkey(), Some(peer.session_pubkey));
    assert_eq!(link.peer_ticket().map(|ticket| ticket.uuid), Some(peer.player));
    link.send(&Message::HandoverPrepare(prepare(9)))
        .expect("send");
    assert_eq!(
        link.recv().expect("recv"),
        Message::HandoverReady(HandoverReady {
            entity: EntityId([9; 16]),
            to_epoch: 2,
        })
    );
    receiver.join().expect("receiver thread");
}

#[test]
fn a_peer_without_endpoints_is_not_listed() {
    let mut directory = PeerDirectory::new();
    directory.announce(
        PEER_B,
        &[],
        Vec::new(),
        CapabilityBitmap::HOST,
        [2; 32],
        NOW,
    );
    let peers = directory.list(PEER_A, NOW);
    assert!(peers.is_empty());
}
