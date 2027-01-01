//! 用真实的 HANDOVER 帧跑一轮 localhost 直连交接：PREPARE → READY → COMMIT。

use std::net::{TcpListener, TcpStream};
use std::thread;

use radionoise_c1::C1Link;
use radionoise_core::handover::HandoverBook;
use radionoise_wire::frame::Frame;
use radionoise_wire::messages::{EntityId, HandoverCommit, HandoverPrepare, HandoverReady, Message};

fn send<S: std::io::Read + std::io::Write>(
    link: &mut C1Link<S>,
    message: &Message,
    corr_id: u32,
) {
    let frame = message.to_frame(corr_id).expect("frame");
    let bytes = frame.encode().expect("encode");
    link.send(&bytes).expect("send");
}

fn recv<S: std::io::Read + std::io::Write>(link: &mut C1Link<S>) -> Message {
    let bytes = link.recv().expect("recv");
    let frame = Frame::decode(&bytes).expect("frame");
    Message::decode(frame.kind, &frame.payload).expect("message")
}

fn handle_connection(stream: TcpStream) -> radionoise_core::handover::Adopted {
    let mut link = C1Link::new(stream).expect("link");
    let mut book = HandoverBook::new();

    let Message::HandoverPrepare(prepare) = recv(&mut link) else {
        panic!("expected HANDOVER_PREPARE");
    };
    let ready = book.on_prepare(&prepare, 11).expect("ready");
    send(&mut link, &Message::HandoverReady(ready), 1);

    let Message::HandoverCommit(commit) = recv(&mut link) else {
        panic!("expected HANDOVER_COMMIT");
    };
    let adopted = book.on_commit(&commit, 30).expect("adopt");
    assert!(!book.frozen(commit.entity));
    adopted
}

#[test]
fn handover_frames_roundtrip_over_a_tcp_link() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
    let address = listener.local_addr().expect("address");
    let receiver = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        handle_connection(stream)
    });

    let stream = TcpStream::connect(address).expect("connect");
    let mut link = C1Link::new(stream).expect("link");
    let mut sender = HandoverBook::new();
    let entity = EntityId([0x51; 16]);
    let state: Vec<u8> = (0..50_000u32).map(|index| (index % 251) as u8).collect();
    let mut final_state = state.clone();
    final_state.extend_from_slice(b"final");

    let prepare: HandoverPrepare = sender
        .begin_outgoing(entity, state.clone(), 4, 5, 10)
        .expect("prepare");
    assert!(sender.frozen(entity));
    send(&mut link, &Message::HandoverPrepare(prepare), 1);

    let Message::HandoverReady(ready) = recv(&mut link) else {
        panic!("expected HANDOVER_READY");
    };
    let commit: HandoverCommit = sender
        .on_ready(&ready, final_state.clone(), 25)
        .expect("commit");
    assert!(!sender.frozen(entity));
    send(&mut link, &Message::HandoverCommit(commit), 2);

    let adopted = receiver.join().expect("receiver");
    assert_eq!(adopted.entity, entity);
    assert_eq!(adopted.state, final_state);
    assert_eq!(adopted.last_tick, 25);
    assert_eq!(adopted.catch_up, 2);
}

#[test]
fn duplicate_prepare_gets_the_same_ready_over_the_link() {
    let entity = EntityId([0x52; 16]);
    let mut receiver = HandoverBook::new();
    let prepare = HandoverPrepare {
        entity,
        state: vec![1, 2, 3],
        from_epoch: 1,
        to_epoch: 2,
    };
    let first: HandoverReady = receiver.on_prepare(&prepare, 5).expect("first");
    let second: HandoverReady = receiver.on_prepare(&prepare, 6).expect("second");
    assert_eq!(first, second);
    assert!(receiver.on_prepare(&HandoverPrepare { to_epoch: 3, ..prepare }, 7).is_none());
}
