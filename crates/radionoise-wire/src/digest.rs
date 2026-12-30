//! 状态哈希（state hash）v0.1。
//!
//! 范围：范围内**所有**位置的方块状态 ID，空气（state 0）也算。实体、方块实体、背包、时间、天气都不在范围内。
//! 区块摘要：对区块内全部位置求 `block_hash(state_id, x, y, z)`，全部异或；未分配的 section 读作 state 0。
//! 区域摘要：区域内已加载区块摘要的异或。区块哈希带绝对坐标，不同区块不会因为内容相同而抵消。
//! `block_hash` 是 4 条 64 位 Zobrist lane 拼成的 32 字节：每条 lane 先做线性混合，
//! 再过 splitmix64 终结器。坐标取 i32 的 u32 位模式，零扩展到 u64。

/// 4 条 lane 的种子。
pub const LANE_SEEDS: [u64; 4] = [
    0x243F_6A88_85A3_08D3,
    0x1319_8A2E_0370_7344,
    0xA409_3822_299F_31D0,
    0x082E_FA98_EC4E_6C89,
];

const STATE_MUL: u64 = 0x9E37_79B9_7F4A_7C15;
const X_MUL: u64 = 0xD6E8_FEB8_6659_FD93;
const Y_MUL: u64 = 0xA5A3_564E_27F8_862F;
const Z_MUL: u64 = 0x8F1B_BCDC_BFA5_A3C1;

const fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

const fn lane(seed: u64, state_id: u32, x: i32, y: i32, z: i32) -> u64 {
    let v = seed
        ^ (state_id as u64).wrapping_mul(STATE_MUL)
        ^ (x as u32 as u64).wrapping_mul(X_MUL)
        ^ (y as u32 as u64).wrapping_mul(Y_MUL)
        ^ (z as u32 as u64).wrapping_mul(Z_MUL);
    mix64(v)
}

/// 单个位置的 Zobrist 值。
pub fn block_hash(state_id: u32, x: i32, y: i32, z: i32) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (index, seed) in LANE_SEEDS.into_iter().enumerate() {
        let bytes = lane(seed, state_id, x, y, z).to_le_bytes();
        out[index * 8..(index + 1) * 8].copy_from_slice(&bytes);
    }
    out
}

fn xor_block(digest: &mut [u8; 32], value: &[u8; 32]) {
    for (a, b) in digest.iter_mut().zip(value) {
        *a ^= b;
    }
}

/// 增量更新：把某位置从 `old_state` 换成 `new_state`。
pub fn update(digest: &mut [u8; 32], x: i32, y: i32, z: i32, old_state: u32, new_state: u32) {
    if old_state == new_state {
        return;
    }
    xor_block(digest, &block_hash(old_state, x, y, z));
    xor_block(digest, &block_hash(new_state, x, y, z));
}

/// 全量重算：对一组位置异或起来。空集合得到全 0。
pub fn digest_blocks(blocks: impl IntoIterator<Item = (i32, i32, i32, u32)>) -> [u8; 32] {
    let mut digest = [0u8; 32];
    for (x, y, z, state_id) in blocks {
        xor_block(&mut digest, &block_hash(state_id, x, y, z));
    }
    digest
}

/// 区域摘要：区域内已加载区块摘要的异或。同一坐标重复传入只保留一条。
pub fn region_digest(chunks: impl IntoIterator<Item = (i32, i32, [u8; 32])>) -> [u8; 32] {
    let mut chunks: Vec<(i32, i32, [u8; 32])> = chunks.into_iter().collect();
    chunks.sort_unstable_by_key(|&(x, z, _)| (x, z));
    chunks.dedup_by_key(|chunk| (chunk.0, chunk.1));
    let mut digest = [0u8; 32];
    for (_, _, chunk) in chunks {
        xor_block(&mut digest, &chunk);
    }
    digest
}

/// 把两份摘要异或起来（区域摘要 = 区块摘要的异或）。
pub fn xor_into(digest: &mut [u8; 32], other: &[u8; 32]) {
    xor_block(digest, other);
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY: &str = "0000000000000000000000000000000000000000000000000000000000000000";
    const SINGLE: &str = "06d475026e4fa49d0aa213d97b4d64e729acbbe9d9df1a592605e87a2bfb29e9";
    const PAIR: &str = "23d289f6b7f41cf9852ff7d4ec42a0b984f1b7057d878fd345f0cd8f9dcdd2d0";
    const MIXED: &str = "9ef463a14811b4e587ec8e4ccf8940d8308ad54d26d1a74cae1d371a273492d1";

    fn hex(bytes: &[u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn known_vectors() {
        assert_eq!(hex(&digest_blocks([])), EMPTY);
        assert_eq!(hex(&block_hash(1, 0, 0, 0)), SINGLE);
        assert_eq!(
            hex(&digest_blocks([(0, 0, 0, 1), (1, 0, 0, 2)])),
            PAIR
        );
        assert_eq!(
            hex(&digest_blocks([(0, 0, 0, 1), (1, 0, 0, 2), (-1, 64, -2, 3)])),
            MIXED
        );
    }

    #[test]
    fn incremental_equals_full_recompute() {
        // 小范围：x∈0..2、y∈-1..1、z∈0..2，初始全是空气（state 0）
        let scope: Vec<(i32, i32, i32)> = (0..2)
            .flat_map(|x| (-1..1).flat_map(move |y| (0..2).map(move |z| (x, y, z))))
            .collect();
        let mut states = std::collections::HashMap::new();
        let mut digest = digest_blocks(scope.iter().map(|&(x, y, z)| (x, y, z, 0)));
        for (x, y, z, state) in [
            (0, 0, 0, 5u32),
            (1, 0, 1, 7),
            (1, 0, 1, 9),
            (0, -1, 1, 3),
            (0, 0, 0, 0),
        ] {
            let old = states.insert((x, y, z), state).unwrap_or(0);
            update(&mut digest, x, y, z, old, state);
        }
        let full = digest_blocks(scope.iter().map(|&(x, y, z)| {
            (x, y, z, states.get(&(x, y, z)).copied().unwrap_or(0))
        }));
        assert_eq!(digest, full);
    }

    #[test]
    fn region_digest_known_vectors() {
        assert_eq!(
            hex(&region_digest([])),
            "0000000000000000000000000000000000000000000000000000000000000000"
        );
        assert_eq!(
            hex(&region_digest([(-1, 0, [0u8; 32])])),
            "0000000000000000000000000000000000000000000000000000000000000000"
        );
        let a: [u8; 32] = std::array::from_fn(|i| i as u8);
        let b: [u8; 32] = std::array::from_fn(|i| (31 - i) as u8);
        let expected = "1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f";
        assert_eq!(hex(&region_digest([(1, 2, a), (0, 0, b)])), expected);
        assert_eq!(hex(&region_digest([(0, 0, b), (1, 2, a)])), expected);
        assert_eq!(
            hex(&region_digest([(0, 0, a), (0, 0, a)])),
            hex(&region_digest([(0, 0, a)]))
        );
    }

    #[test]
    fn order_does_not_matter() {
        let a = digest_blocks([(0, 0, 0, 1), (1, 2, 3, 4)]);
        let b = digest_blocks([(1, 2, 3, 4), (0, 0, 0, 1)]);
        assert_eq!(a, b);
        let mut xor = a;
        xor_into(&mut xor, &a);
        assert_eq!(xor, [0u8; 32]);
    }

    #[test]
    fn same_state_update_is_noop() {
        let mut d = digest_blocks([(0, 0, 0, 1)]);
        let before = d;
        update(&mut d, 0, 0, 0, 1, 1);
        assert_eq!(d, before);
    }
}
