//! 合成热状态更新的流量对比：原始、C0B 持续 deflate、C1 持续 Zstd。
//!
//! 500 条 400 字节的帧；每条把序号写进前 4 字节，再改后面两个字节。批模式每 10 条合成一条消息。
//! 所有结果都解回原文核对，避免只测不解。

use radionoise_c1::{C1Decoder, C1Encoder};
use radionoise_wire::compress::{BatchCompressor, BatchDecompressor};

const FRAMES: usize = 500;
const FRAME_LEN: usize = 400;
const PER_BATCH: usize = 10;

fn frames() -> Vec<Vec<u8>> {
    let mut state: Vec<u8> = (0..FRAME_LEN).map(|index| ((index * 37 + 11) % 251) as u8).collect();
    let mut out = Vec::with_capacity(FRAMES);
    for index in 0..FRAMES {
        state[..4].copy_from_slice(&(index as u32).to_le_bytes());
        let first = 4 + ((index * 17) % (FRAME_LEN - 4));
        let second = 4 + ((index * 29) % (FRAME_LEN - 4));
        state[first] ^= 0x01;
        state[second] ^= 0x10;
        out.push(state.clone());
    }
    out
}

fn batches(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    frames
        .chunks(PER_BATCH)
        .map(|chunk| chunk.iter().flatten().copied().collect())
        .collect()
}

fn main() {
    let frames = frames();
    let batch = batches(&frames);
    let raw = frames.iter().map(Vec::len).sum::<usize>();

    let mut encoder = C1Encoder::new().expect("C1 encoder");
    let mut decoder = C1Decoder::new().expect("C1 decoder");
    let mut c1_single = 0;
    for frame in &frames {
        let record = encoder.encode(frame).expect("encode");
        c1_single += record.len();
        let decoded = decoder.decode(&record).expect("decode");
        assert_eq!(decoded, vec![frame.clone()]);
    }

    let mut c0b = BatchCompressor::new();
    let mut c0b_decoder = BatchDecompressor::new();
    let mut c0b_single = 0;
    for frame in &frames {
        let compressed = c0b.compress(frame).expect("compress");
        c0b_single += compressed.len();
        assert_eq!(c0b_decoder.decompress(&compressed).expect("decompress"), *frame);
    }

    let mut encoder = C1Encoder::new().expect("C1 encoder");
    let mut decoder = C1Decoder::new().expect("C1 decoder");
    let mut c1_batch = 0;
    for chunk in frames.chunks(PER_BATCH) {
        let refs: Vec<&[u8]> = chunk.iter().map(Vec::as_slice).collect();
        let record = encoder.encode_batch(&refs).expect("encode batch");
        c1_batch += record.len();
        assert_eq!(decoder.decode(&record).expect("decode"), chunk);
    }

    let mut c0b = BatchCompressor::new();
    let mut c0b_decoder = BatchDecompressor::new();
    let mut c0b_batch = 0;
    for message in &batch {
        let compressed = c0b.compress(message).expect("compress");
        c0b_batch += compressed.len();
        assert_eq!(c0b_decoder.decompress(&compressed).expect("decompress"), *message);
    }

    println!("frames={FRAMES} frame_len={FRAME_LEN} per_batch={PER_BATCH} raw={raw}");
    println!("single: c1_zstd={c1_single} c0b_deflate={c0b_single}");
    println!("batch:  c1_zstd={c1_batch} c0b_deflate={c0b_batch}");
    for (name, size) in [
        ("c1 single", c1_single),
        ("c0b single", c0b_single),
        ("c1 batch", c1_batch),
        ("c0b batch", c0b_batch),
    ] {
        println!(
            "{name}: {size} bytes, {:.2}% of raw, saves {:.1}%",
            size as f64 * 100.0 / raw as f64,
            100.0 - size as f64 * 100.0 / raw as f64
        );
    }
}
