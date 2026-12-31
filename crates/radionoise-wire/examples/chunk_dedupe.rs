//! 模拟一个 4 MiB 的内容从旧版改到新版，比较整块重传、固定 64 KiB 分块与
//! 内容定义分块各自要传多少字节。

use radionoise_wire::chunking::{Chunking, chunk_list, split};
use radionoise_wire::messages::BlobId;
use sha2::{Digest, Sha256};

const LEN: usize = 4 * 1024 * 1024;
const FIXED: usize = 64 * 1024;

fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = value;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn data(len: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = seed;
    while out.len() < len {
        state = splitmix64(state);
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn sha256(data: &[u8]) -> BlobId {
    let mut hasher = Sha256::new();
    hasher.update(data);
    BlobId(hasher.finalize().into())
}

fn sent_bytes(parts: &[&[u8]], ids: &[BlobId], have: &std::collections::HashSet<BlobId>) -> usize {
    parts
        .iter()
        .zip(ids)
        .filter(|(_, id)| !have.contains(id))
        .map(|(part, _)| part.len())
        .sum()
}

fn main() {
    let before = data(LEN, 7);
    let mut after = before.clone();
    // 插入 64 字节，再改 16 字节，模拟资源包或区块快照的小改动。
    after.splice(1_500_000..1_500_000, data(64, 99));
    for byte in &mut after[3_000_000..3_000_016] {
        *byte ^= 0x5a;
    }

    let chunking = Chunking::DEFAULT;
    let old = chunk_list(&before, chunking);
    let new = chunk_list(&after, chunking);
    let old_ids: std::collections::HashSet<BlobId> = old.chunks.iter().copied().collect();
    let parts = split(&after, chunking);
    let cdc_sent = sent_bytes(&parts, &new.chunks, &old_ids);
    let cdc_reused = after.len() - cdc_sent;

    let old_fixed: std::collections::HashSet<BlobId> =
        before.chunks(FIXED).map(sha256).collect();
    let fixed_parts: Vec<&[u8]> = after.chunks(FIXED).collect();
    let fixed_sent: usize = fixed_parts
        .iter()
        .filter(|part| !old_fixed.contains(&sha256(part)))
        .map(|part| part.len())
        .sum();

    println!("before={} after={}", before.len(), after.len());
    println!(
        "cdc chunks: before={} after={} reused_bytes={} sent={} saved={:.2}%",
        old.chunks.len(),
        new.chunks.len(),
        cdc_reused,
        cdc_sent,
        100.0 * (1.0 - cdc_sent as f64 / after.len() as f64)
    );
    println!(
        "fixed {} KiB chunks: sent={} saved={:.2}%",
        FIXED / 1024,
        fixed_sent,
        100.0 * (1.0 - fixed_sent as f64 / after.len() as f64)
    );
}
