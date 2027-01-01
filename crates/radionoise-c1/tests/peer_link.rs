//! localhost TCP 上的对等链路：握手完成后收发交接消息，坏票据在握手时被拒。

use std::net::{TcpListener, TcpStream};
use std::thread;

use radionoise_c1::{PeerLink, PeerLinkError};
use radionoise_core::c1auth::AuthError;
use radionoise_core::ticket::{SessionKeys, sign_ticket};
use radionoise_wire::messages::{
    CapabilityBitmap, EntityId, HandoverPrepare, HandoverReady, Message, PlayerId, RoomId,
    SessionTicket, Signature,
};

const ROOM: [u8; 16] = [7; 16];
const NOW: u64 = 5_000;
const EXPIRES: i64 = 10_000;

fn authority_keys(seed: u8) -> SessionKeys {
    SessionKeys::from_seed([seed; 32])
}

fn ticket(authority: &SessionKeys, seed: u8, expires_at: i64) -> SessionTicket {
    let keys = SessionKeys::from_seed([seed; 32]);
    let mut ticket = SessionTicket {
        uuid: PlayerId([seed; 16]),
        room_id: RoomId(ROOM),
        epoch: 1,
        session_pubkey: keys.public_key(),
        expires_at,
        caps: CapabilityBitmap::HOST,
        sig: Signature([0; 64]),
    };
    sign_ticket(authority, &mut ticket);
    ticket
}

fn prepare() -> HandoverPrepare {
    HandoverPrepare {
        entity: EntityId([9; 16]),
        state: b"entity-state".to_vec(),
        from_epoch: 1,
        to_epoch: 2,
    }
}

#[test]
fn peer_link_handshakes_then_carries_handover_messages() {
    let authority = authority_keys(0x11);
    let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
    let address = listener.local_addr().expect("address");
    let responder_authority = authority_keys(0x11);
    let receiver = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut link = PeerLink::accept(
            stream,
            SessionKeys::from_seed([2; 32]),
            ticket(&responder_authority, 2, EXPIRES),
            responder_authority.public_key(),
            NOW,
        )
        .expect("accept");
        assert!(link.is_ready());
        assert_eq!(
            link.peer_session_pubkey(),
            Some(SessionKeys::from_seed([1; 32]).public_key())
        );
        assert!(link.peer_ticket().is_some());
        assert_eq!(
            link.recv().expect("recv"),
            Message::HandoverPrepare(prepare())
        );
        link.send(&Message::HandoverReady(HandoverReady {
            entity: EntityId([9; 16]),
            to_epoch: 2,
        }))
        .expect("send");
    });

    let stream = TcpStream::connect(address).expect("connect");
    let mut link = PeerLink::connect(
        stream,
        SessionKeys::from_seed([1; 32]),
        ticket(&authority, 1, EXPIRES),
        authority.public_key(),
        NOW,
    )
    .expect("connect");
    assert!(link.is_ready());
    assert_eq!(
        link.peer_session_pubkey(),
        Some(SessionKeys::from_seed([2; 32]).public_key())
    );
    link.send(&Message::HandoverPrepare(prepare()))
        .expect("send");
    assert_eq!(
        link.recv().expect("recv"),
        Message::HandoverReady(HandoverReady {
            entity: EntityId([9; 16]),
            to_epoch: 2,
        })
    );
    receiver.join().expect("receiver");
}

#[test]
fn peer_link_refuses_a_ticket_from_another_authority() {
    let authority = authority_keys(0x11);
    let intruder = authority_keys(0x22);
    let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
    let address = listener.local_addr().expect("address");
    let receiver = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        PeerLink::accept(
            stream,
            SessionKeys::from_seed([2; 32]),
            ticket(&intruder, 2, EXPIRES),
            intruder.public_key(),
            NOW,
        )
        .err()
        .expect("handshake should fail")
    });

    let stream = TcpStream::connect(address).expect("connect");
    let result = PeerLink::connect(
        stream,
        SessionKeys::from_seed([1; 32]),
        ticket(&authority, 1, EXPIRES),
        authority.public_key(),
        NOW,
    );
    assert!(result.is_err());
    let responder_error = receiver.join().expect("receiver");
    assert!(matches!(
        responder_error,
        PeerLinkError::Auth(AuthError::Ticket)
    ));
}

#[test]
fn peer_link_refuses_an_expired_ticket() {
    let authority = authority_keys(0x11);
    let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
    let address = listener.local_addr().expect("address");
    let responder_authority = authority_keys(0x11);
    let receiver = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        PeerLink::accept(
            stream,
            SessionKeys::from_seed([2; 32]),
            ticket(&responder_authority, 2, EXPIRES),
            responder_authority.public_key(),
            NOW,
        )
        .err()
        .expect("handshake should fail")
    });

    let stream = TcpStream::connect(address).expect("connect");
    let result = PeerLink::connect(
        stream,
        SessionKeys::from_seed([1; 32]),
        ticket(&authority, 1, NOW as i64 - 60_000),
        authority.public_key(),
        NOW,
    );
    assert!(result.is_err());
    let responder_error = receiver.join().expect("receiver");
    assert!(matches!(
        responder_error,
        PeerLinkError::Auth(AuthError::Expired)
    ));
}
