//! 用类似方块实体更新的重复消息量一下持久压缩流的字节数，并和每个消息各压一次的
//! 连接级压缩比。
use radionoise_wire::compress::{BatchCompressor, BatchDecompressor};

const MESSAGES: usize = 500;
const MESSAGE_LEN: usize = 400;
const MC_THRESHOLD: usize = 256;

fn varint_len(mut value: usize) -> usize {
    let mut len = 1;
    while value >= 128 {
        value >>= 7;
        len += 1;
    }
    len
}

/// 模拟 Minecraft 连接对一个消息的字节开销：小于阈值不压，否则长度前缀加 deflate。
fn vanilla_size(message: &[u8]) -> usize {
    if message.len() < MC_THRESHOLD {
        return message.len() + 1;
    }
    let mut fresh = BatchCompressor::new();
    let mut envelope = fresh.compress(message).unwrap();
    envelope.truncate(envelope.len() - 5); // 去掉信封头，只留 deflate 字节
    varint_len(message.len()) + envelope.len()
}

fn main() {
    let base: Vec<u8> = (0..MESSAGE_LEN)
        .map(|i| b"radionoise-block-entity-record-".get(i % 32).copied().unwrap_or(b'x'))
        .collect();
    let mut encoder = BatchCompressor::new();
    let mut decoder = BatchDecompressor::new();
    let mut raw = 0usize;
    let mut wire = 0usize;
    let mut vanilla = 0usize;
    for i in 0..MESSAGES {
        let mut message = base.clone();
        message[100] = (i & 0xff) as u8;
        message[101] = (i >> 8) as u8;
        message[200] = (i % 7) as u8;
        let envelope = encoder.compress(&message).unwrap();
        assert_eq!(decoder.decompress(&envelope).unwrap(), message);
        raw += message.len();
        wire += envelope.len();
        vanilla += vanilla_size(&message);
    }
    println!("raw={raw} wire={wire}");
    println!("vanilla-per-message={vanilla}");
    println!("saved-vs-raw={:.2}%", 100.0 * (1.0 - wire as f64 / raw as f64));
    println!("saved-vs-per-message-compressed={:.2}%", 100.0 * (1.0 - wire as f64 / vanilla as f64));
}
