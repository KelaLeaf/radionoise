//! 通用字节补丁：以旧内容为基线，用复制基线段与插入字面量表示新内容。
//! 补丁自身带基线与结果的 SHA-256，接收方先核基线再套用，最后核结果。

use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::messages::BlobId;

/// 补丁对象的前缀。
pub const PATCH_MAGIC: &[u8; 8] = b"RNPATCH1";
/// 最小匹配长度，低于它直接用字面量。
const MIN_MATCH: usize = 16;
/// 同一基线块最多尝试几个候选位置。
const MAX_CANDIDATES: usize = 8;

/// 一条补丁操作。`Copy` 从基线复制，`Insert` 是原样字节。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PatchOp {
    Copy { offset: u32, len: u32 },
    Insert(Vec<u8>),
}

/// 把基线 blob 变成目标 blob 的补丁。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Patch {
    pub base: BlobId,
    pub blob: BlobId,
    pub ops: Vec<PatchOp>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PatchError {
    BadMagic,
    Decode(postcard::Error),
    BaseMismatch { expected: [u8; 32], actual: [u8; 32] },
    OutOfRange { offset: usize, len: usize, base_len: usize },
    HashMismatch { expected: [u8; 32], actual: [u8; 32] },
}

impl fmt::Display for PatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic => f.write_str("不是补丁对象"),
            Self::Decode(error) => write!(f, "补丁解码失败：{error}"),
            Self::BaseMismatch { expected, actual } => write!(
                f,
                "基线哈希不符：期望 {}，得到 {}",
                hex(expected),
                hex(actual)
            ),
            Self::OutOfRange {
                offset,
                len,
                base_len,
            } => write!(
                f,
                "复制越界：从 {offset} 取 {len} 字节，基线只有 {base_len} 字节"
            ),
            Self::HashMismatch { expected, actual } => write!(
                f,
                "结果哈希不符：期望 {}，得到 {}",
                hex(expected),
                hex(actual)
            ),
        }
    }
}

impl std::error::Error for PatchError {}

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

/// 16 字节块的快速键，只用来挑候选，命中后按字节核对。
fn block_key(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// 比较基线与目标，产出补丁。基线与目标都不超过 u32 字节上限（协议里 blob 大小就是 u32）。
pub fn diff(base: &[u8], target: &[u8]) -> Patch {
    let mut positions: HashMap<u64, Vec<usize>> = HashMap::new();
    if base.len() >= MIN_MATCH {
        for at in 0..=base.len() - MIN_MATCH {
            let entry = positions
                .entry(block_key(&base[at..at + MIN_MATCH]))
                .or_default();
            if entry.len() < MAX_CANDIDATES {
                entry.push(at);
            }
        }
    }

    let mut ops: Vec<PatchOp> = Vec::new();
    let mut pending: Vec<u8> = Vec::new();
    let mut at = 0usize;
    while at < target.len() {
        let mut best: Option<(usize, usize)> = None;
        if at + MIN_MATCH <= target.len() {
            let key = block_key(&target[at..at + MIN_MATCH]);
            if let Some(candidates) = positions.get(&key) {
                for &base_at in candidates {
                    let limit = (base.len() - base_at).min(target.len() - at);
                    let mut len = 0usize;
                    while len < limit && base[base_at + len] == target[at + len] {
                        len += 1;
                    }
                    if len >= MIN_MATCH && best.is_none_or(|(_, best_len)| len > best_len) {
                        best = Some((base_at, len));
                    }
                }
            }
        }
        match best {
            Some((base_at, len)) => {
                if !pending.is_empty() {
                    ops.push(PatchOp::Insert(std::mem::take(&mut pending)));
                }
                // 紧接上一段复制的连续基线段合并成一条。
                if let Some(PatchOp::Copy {
                    offset,
                    len: previous,
                }) = ops.last_mut()
                    && *offset as usize + *previous as usize == base_at
                    && (len as u32) <= u32::MAX.saturating_sub(*previous)
                {
                    *previous += len as u32;
                    at += len;
                    continue;
                }
                ops.push(PatchOp::Copy {
                    offset: base_at as u32,
                    len: len as u32,
                });
                at += len;
            }
            None => {
                pending.push(target[at]);
                at += 1;
            }
        }
    }
    if !pending.is_empty() {
        ops.push(PatchOp::Insert(pending));
    }
    Patch {
        base: BlobId(sha256(base)),
        blob: BlobId(sha256(target)),
        ops,
    }
}

impl Patch {
    /// 对象字节：`RNPATCH1` 前缀加 postcard 编码。
    pub fn to_bytes(&self) -> Result<Vec<u8>, PatchError> {
        let body = postcard::to_allocvec(self).map_err(PatchError::Decode)?;
        let mut out = Vec::with_capacity(PATCH_MAGIC.len() + body.len());
        out.extend_from_slice(PATCH_MAGIC);
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PatchError> {
        let body = bytes.strip_prefix(PATCH_MAGIC).ok_or(PatchError::BadMagic)?;
        postcard::from_bytes(body).map_err(PatchError::Decode)
    }

    /// 套用补丁：先核对基线哈希，再执行操作，最后核对结果哈希。任何一步不符都报错，不返回半成品。
    pub fn apply(&self, base: &[u8]) -> Result<Vec<u8>, PatchError> {
        let base_actual = sha256(base);
        if base_actual != self.base.0 {
            return Err(PatchError::BaseMismatch {
                expected: self.base.0,
                actual: base_actual,
            });
        }
        let mut out = Vec::new();
        for op in &self.ops {
            match op {
                PatchOp::Copy { offset, len } => {
                    let offset = *offset as usize;
                    let len = *len as usize;
                    let end = offset.checked_add(len).ok_or(PatchError::OutOfRange {
                        offset,
                        len,
                        base_len: base.len(),
                    })?;
                    if end > base.len() {
                        return Err(PatchError::OutOfRange {
                            offset,
                            len,
                            base_len: base.len(),
                        });
                    }
                    out.extend_from_slice(&base[offset..end]);
                }
                PatchOp::Insert(data) => out.extend_from_slice(data),
            }
        }
        let actual = sha256(&out);
        if actual != self.blob.0 {
            return Err(PatchError::HashMismatch {
                expected: self.blob.0,
                actual,
            });
        }
        Ok(out)
    }

    /// 补丁对象编码后的字节数（含前缀）。
    pub fn encoded_len(&self) -> Option<usize> {
        postcard::to_allocvec(self)
            .ok()
            .map(|body| PATCH_MAGIC.len() + body.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn edited(base: &[u8]) -> Vec<u8> {
        let mut target = base.to_vec();
        target.splice(10_000..10_000, synth(32, 5));
        for byte in &mut target[30_000..30_005] {
            *byte ^= 0x5a;
        }
        target.drain(50_000..50_010);
        target
    }

    #[test]
    fn diff_and_apply_roundtrip() {
        let base = synth(64 * 1024, 11);
        let target = edited(&base);
        let patch = diff(&base, &target);
        assert_eq!(patch.base, BlobId(sha256(&base)));
        assert_eq!(patch.blob, BlobId(sha256(&target)));
        assert_eq!(patch.apply(&base).unwrap(), target);

        let bytes = patch.to_bytes().unwrap();
        let decoded = Patch::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, patch);
        assert_eq!(Patch::from_bytes(b"not a patch"), Err(PatchError::BadMagic));
    }

    #[test]
    fn small_edits_use_far_fewer_bytes_than_the_target() {
        let base = synth(256 * 1024, 3);
        let target = edited(&base);
        let patch = diff(&base, &target);
        let encoded = patch.encoded_len().unwrap();
        assert!(
            encoded * 20 < target.len(),
            "补丁 {encoded} 字节，目标 {} 字节",
            target.len()
        );
        assert_eq!(patch.apply(&base).unwrap(), target);
    }

    #[test]
    fn identical_and_empty_targets() {
        let base = synth(40_000, 7);
        let same = diff(&base, &base);
        assert_eq!(same.apply(&base).unwrap(), base);
        assert!(same.encoded_len().unwrap() < 100);

        let empty = diff(&base, &[]);
        assert!(empty.ops.is_empty());
        assert_eq!(empty.apply(&base).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn apply_checks_base_and_result() {
        let base = synth(64 * 1024, 13);
        let target = edited(&base);
        let patch = diff(&base, &target);

        let wrong = synth(64 * 1024, 14);
        assert!(matches!(
            patch.apply(&wrong),
            Err(PatchError::BaseMismatch { .. })
        ));

        let mut tampered = patch.clone();
        let Some(PatchOp::Insert(data)) = tampered.ops.iter_mut().find(|op| matches!(op, PatchOp::Insert(_)))
        else {
            panic!("补丁里应该有插入段");
        };
        data[0] ^= 0xff;
        assert!(matches!(
            tampered.apply(&base),
            Err(PatchError::HashMismatch { .. })
        ));

        let mut forged = patch;
        forged.ops.push(PatchOp::Copy {
            offset: 65_530,
            len: 100,
        });
        assert!(matches!(
            forged.apply(&base),
            Err(PatchError::OutOfRange { .. })
        ));
    }
}
