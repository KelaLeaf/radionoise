//! 在 localhost TCP 的 C1 链路上跑一轮对等握手：PEER_HELLO → PEER_ACCEPT → PEER_CONFIRM。

use std::net::{TcpListener, TcpStream};
use std::thread;

use radionoise_c1::C1Link;
use radionoise_core::c1auth::PeerHandshake;
use radionoise_core::mock::MockHost;
use radionoise_core::ticket::{SessionKeys, sign_ticket};
use radionoise_wire::frame::Frame;
use radionoise_wire::messages::{
    CapabilityBitmap, Message, PeerAccept, PeerConfirm, PeerHello, PlayerId, RoomId, SessionTicket,
    Signature,
};

const ROOM: [u8; 16] = [7; 16];
const NOW: u64 = 5_000;

fn authority() -> SessionKeys {
    SessionKeys::from_seed([0x11; 32])
}

fn side(authority: &SessionKeys, seed: u8) -> PeerHandshake {
    let keys = SessionKeys::from_seed([seed; 32]);
    let mut ticket = SessionTicket {
        uuid: PlayerId([seed; 16]),
        room_id: RoomId(ROOM),
        epoch: 1,
        session_pubkey: keys.public_key(),
        expires_at: 10_000,
        caps: CapabilityBitmap::HOST,
        sig: Signature([0; 64]),
    };
    sign_ticket(authority, &mut ticket);
    PeerHandshake::new(keys, ticket, authority.public_key()).expect("handshake")
}

fn send<S: std::io::Read + std::io::Write>(link: &mut C1Link<S>, message: Message, corr: u32) {
    let frame = message.to_frame(corr).expect("frame");
    link.send(&frame.encode().expect("encode")).expect("send");
}

fn recv<S: std::io::Read + std::io::Write>(link: &mut C1Link<S>) -> Message {
    let bytes = link.recv().expect("recv");
    let frame = Frame::decode(&bytes).expect("frame");
    Message::decode(frame.kind, &frame.payload).expect("message")
}

#[test]
fn peer_handshake_over_a_tcp_link_authenticates_both_sides() {
    let authority = authority();
    let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
    let address = listener.local_addr().expect("address");
    let responder_authority = SessionKeys::from_seed([0x11; 32]);
    let receiver = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut link = C1Link::new(stream).expect("link");
        let mut host = MockHost::default();
        let mut responder = side(&responder_authority, 2);
        let Message::PeerHello(hello) = recv(&mut link) else {
            panic!("expected PEER_HELLO");
        };
        let accept = responder
            .answer(&mut host, &hello, NOW)
            .expect("accept");
        send(&mut link, Message::PeerAccept(accept), 1);
        let Message::PeerConfirm(confirm) = recv(&mut link) else {
            panic!("expected PEER_CONFIRM");
        };
        responder.finish(&confirm).expect("finish");
        assert!(responder.is_ready());
        responder.peer_session_pubkey()
    });

    let stream = TcpStream::connect(address).expect("connect");
    let mut link = C1Link::new(stream).expect("link");
    let mut host = MockHost::default();
    let mut initiator = side(&authority, 1);
    let hello = initiator.start(&mut host).expect("start");
    send(&mut link, Message::PeerHello(hello), 1);
    let Message::PeerAccept(accept) = recv(&mut link) else {
        panic!("expected PEER_ACCEPT");
    };
    let confirm = initiator.confirm(&accept, NOW).expect("confirm");
    send(&mut link, Message::PeerConfirm(confirm), 2);
    assert!(initiator.is_ready());
    let initiator_pubkey_seen_by_responder = receiver.join().expect("receiver");
    assert_eq!(
        initiator_pubkey_seen_by_responder,
        Some(SessionKeys::from_seed([1; 32]).public_key())
    );
    assert_eq!(
        initiator.peer_session_pubkey(),
        Some(SessionKeys::from_seed([2; 32]).public_key())
    );
    // 确认类型标注在编译期把三种握手消息都覆盖到。
    let _ = |_: PeerHello, _: PeerAccept, _: PeerConfirm| {};
}
