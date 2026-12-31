//! 内容定义分块：按滚动哈希找边界，内容小幅改动只影响附近的分块。
//! 分块按 SHA-256 寻址，用于传输时复用接收方已有的分块。

use std::fmt;
use std::ops::Range;

use sha2::{Digest, Sha256};

use crate::messages::BlobId;

/// 分块参数。`avg` 必须是 2 的幂；`min <= avg <= max`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chunking {
    pub min: usize,
    pub avg: usize,
    pub max: usize,
}

impl Chunking {
    /// 16 KiB / 64 KiB / 256 KiB，上限跟 `BLOB_REQ` 的默认分片一致。
    pub const DEFAULT: Self = Self {
        min: 16 * 1024,
        avg: 64 * 1024,
        max: 256 * 1024,
    };

    pub const fn new(min: usize, avg: usize, max: usize) -> Option<Self> {
        if min == 0 || min > avg || avg > max || !avg.is_power_of_two() {
            return None;
        }
        Some(Self { min, avg, max })
    }

    fn mask(self) -> u64 {
        (self.avg as u64) - 1
    }
}

/// 分块清单：一个 blob 的全部内容按顺序拼起来后各分块的 SHA-256。
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ChunkList {
    pub total_len: u64,
    pub chunks: Vec<BlobId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChunkError {
    Count { expected: usize, actual: usize },
    Size { expected: u64, actual: u64 },
    Hash {
        index: usize,
        expected: [u8; 32],
        actual: [u8; 32],
    },
}

impl fmt::Display for ChunkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Count { expected, actual } => {
                write!(f, "分块数量不符：期望 {expected}，收到 {actual}")
            }
            Self::Size { expected, actual } => {
                write!(f, "分块总长度不符：期望 {expected}，得到 {actual}")
            }
            Self::Hash {
                index,
                expected,
                actual,
            } => write!(
                f,
                "第 {index} 个分块的哈希不符：期望 {}，得到 {}",
                hex(expected),
                hex(actual)
            ),
        }
    }
}

impl std::error::Error for ChunkError {}

fn hex(bytes: &[u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

const fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = value;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

const fn gear_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut index = 0usize;
    while index < 256 {
        table[index] = splitmix64(index as u64 ^ 0x5241_4449_4f4e_4f49);
        index += 1;
    }
    table
}

static GEAR: [u64; 256] = gear_table();

fn next_cut(data: &[u8], chunking: Chunking) -> usize {
    let len = data.len();
    if len <= chunking.min {
        return len;
    }
    let limit = len.min(chunking.max);
    let mask = chunking.mask();
    let mut hash = 0u64;
    for &byte in &data[..chunking.min] {
        hash = (hash << 1).wrapping_add(GEAR[byte as usize]);
    }
    let mut at = chunking.min;
    while at < limit {
        hash = (hash << 1).wrapping_add(GEAR[data[at] as usize]);
        if hash & mask == 0 {
            return at + 1;
        }
        at += 1;
    }
    limit
}

/// 按顺序切出各分块在原数据里的区间。空数据没有分块。
pub fn chunk_ranges(data: &[u8], chunking: Chunking) -> Vec<Range<usize>> {
    let mut ranges = Vec::new();
    let mut at = 0usize;
    while at < data.len() {
        let end = at + next_cut(&data[at..], chunking);
        ranges.push(at..end);
        at = end;
    }
    ranges
}

/// 切出各分块的内容。
pub fn split<'a>(data: &'a [u8], chunking: Chunking) -> Vec<&'a [u8]> {
    chunk_ranges(data, chunking)
        .into_iter()
        .map(|range| &data[range])
        .collect()
}

/// 一个 blob 的分块清单。
pub fn chunk_list(data: &[u8], chunking: Chunking) -> ChunkList {
    ChunkList {
        total_len: data.len() as u64,
        chunks: split(data, chunking)
            .into_iter()
            .map(|part| BlobId(sha256(part)))
            .collect(),
    }
}

/// 按清单拼回原内容：先核对每块的哈希，再核对块数与总长度。
pub fn reassemble(parts: &[&[u8]], list: &ChunkList) -> Result<Vec<u8>, ChunkError> {
    if parts.len() != list.chunks.len() {
        return Err(ChunkError::Count {
            expected: list.chunks.len(),
            actual: parts.len(),
        });
    }
    let mut out = Vec::new();
    for (index, (part, expected)) in parts.iter().zip(&list.chunks).enumerate() {
        let actual = sha256(part);
        if actual != expected.0 {
            return Err(ChunkError::Hash {
                index,
                expected: expected.0,
                actual,
            });
        }
        out.extend_from_slice(part);
    }
    if out.len() as u64 != list.total_len {
        return Err(ChunkError::Size {
            expected: list.total_len,
            actual: out.len() as u64,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn chunks_cover_the_input_within_bounds() {
        let input = data(1024 * 1024 + 123, 7);
        let ranges = chunk_ranges(&input, Chunking::DEFAULT);
        assert!(!ranges.is_empty());
        assert_eq!(ranges.first().unwrap().start, 0);
        assert_eq!(ranges.last().unwrap().end, input.len());
        for pair in ranges.windows(2) {
            assert_eq!(pair[0].end, pair[1].start);
        }
        for (index, range) in ranges.iter().enumerate() {
            let len = range.end - range.start;
            assert!(len <= Chunking::DEFAULT.max, "第 {index} 块超过上限：{len}");
            if index + 1 < ranges.len() {
                assert!(len >= Chunking::DEFAULT.min, "第 {index} 块低于下限：{len}");
            }
            assert!(!input[range.clone()].is_empty());
        }
        // 同一输入两次切分结果一致。
        assert_eq!(ranges, chunk_ranges(&input, Chunking::DEFAULT));
    }

    #[test]
    fn small_and_empty_inputs() {
        assert!(chunk_ranges(&[], Chunking::DEFAULT).is_empty());
        assert!(chunk_list(&[], Chunking::DEFAULT).chunks.is_empty());
        let small = data(Chunking::DEFAULT.min, 3);
        let parts = split(&small, Chunking::DEFAULT);
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0], small.as_slice());
    }

    #[test]
    fn invalid_parameters_are_rejected() {
        assert!(Chunking::new(0, 64, 256).is_none());
        assert!(Chunking::new(96, 64, 256).is_none());
        assert!(Chunking::new(16, 60, 256).is_none());
        assert!(Chunking::new(16, 64, 32).is_none());
        assert_eq!(Chunking::new(16, 64, 256), Some(Chunking { min: 16, avg: 64, max: 256 }));
    }

    #[test]
    fn small_edit_keeps_most_chunks() {
        let chunking = Chunking::new(4 * 1024, 8 * 1024, 32 * 1024).unwrap();
        let before = data(512 * 1024, 11);
        let old = chunk_list(&before, chunking);
        let mut after = before.clone();
        after.splice(200_000..200_000, data(64, 99));
        let new = chunk_list(&after, chunking);
        let old_ids: std::collections::HashSet<_> = old.chunks.iter().collect();
        let mut reused = 0usize;
        let parts = split(&after, chunking);
        for (part, id) in parts.iter().zip(&new.chunks) {
            if old_ids.contains(id) {
                reused += part.len();
            }
        }
        // 插入点附近会变，其余分块按内容对齐后复用。
        assert!(
            reused * 2 > after.len(),
            "复用字节 {reused} 不到插入后总长 {} 的一半",
            after.len()
        );
    }

    #[test]
    fn reassemble_checks_each_chunk_and_total_len() {
        let input = data(100 * 1024, 5);
        let list = chunk_list(&input, Chunking::new(4 * 1024, 8 * 1024, 32 * 1024).unwrap());
        let parts = split(&input, Chunking::new(4 * 1024, 8 * 1024, 32 * 1024).unwrap());
        assert_eq!(reassemble(&parts, &list).unwrap(), input);

        let mut bad = parts.clone();
        bad[0] = &bad[0][..bad[0].len() - 1];
        assert!(matches!(
            reassemble(&bad, &list),
            Err(ChunkError::Hash { index: 0, .. })
        ));
        assert!(matches!(
            reassemble(&parts[..parts.len() - 1], &list),
            Err(ChunkError::Count { .. })
        ));

        let mut wrong_len = list.clone();
        wrong_len.total_len += 1;
        assert!(matches!(
            reassemble(&parts, &wrong_len),
            Err(ChunkError::Size { .. })
        ));
    }
}
