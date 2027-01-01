//! 用 localhost TCP 验证 C1 批量发送：多条消息共用一条记录，超过明文上限时切记录。

use std::net::{TcpListener, TcpStream};
use std::thread;

use radionoise_c1::C1Link;

fn payload(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| seed.wrapping_add((index % 251) as u8))
        .collect()
}

#[test]
fn send_batch_roundtrips_and_splits_at_the_limit() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
    let address = listener.local_addr().expect("address");
    let expected = vec![
        payload(1, 600 * 1024),
        payload(2, 600 * 1024),
        payload(3, 1024 * 1024),
        payload(4, 16),
    ];
    let want = expected.clone();
    let receiver = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut link = C1Link::new(stream).expect("link");
        let mut got = Vec::new();
        for _ in 0..want.len() {
            got.push(link.recv().expect("recv"));
        }
        assert_eq!(got, want);
        link.send(&[0xAB; 32]).expect("send reply");
    });

    let stream = TcpStream::connect(address).expect("connect");
    let mut link = C1Link::new(stream).expect("link");
    let refs: Vec<&[u8]> = expected.iter().map(Vec::as_slice).collect();
    assert!(link.send_batch(&refs).expect("send batch") > 0);
    let reply = link.recv().expect("reply");
    assert_eq!(reply, vec![0xAB; 32]);
    receiver.join().expect("receiver");
}
