//! 量一个小改动在补丁与整块传输之间差多少字节：1 MiB 内容插入 64 字节、改 128 字节、删 40 字节。

use radionoise_wire::patch::diff;

fn synth(len: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = seed;
    while out.len() < len {
        state = state.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        state ^= state >> 30;
        state = state.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        state ^= state >> 27;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn main() {
    let base = synth(1024 * 1024, 11);
    let mut target = base.clone();
    target.splice(200_000..200_000, synth(64, 5));
    for byte in &mut target[600_000..600_128] {
        *byte ^= 0x5a;
    }
    target.drain(850_000..850_040);

    let patch = diff(&base, &target);
    let bytes = patch.encoded_len().expect("encode patch");
    assert_eq!(patch.apply(&base).unwrap(), target);

    println!("base={} target={}", base.len(), target.len());
    println!("patch_ops={} patch_bytes={}", patch.ops.len(), bytes);
    println!(
        "saved={:.3}%",
        100.0 * (1.0 - bytes as f64 / target.len() as f64)
    );
}
