//! git 式检查点对象：区块 blob → 区域 tree → 检查点。设计见 `docs/radionoise-git-model.md`。
//!
//! 对象 id 是编码后字节的 SHA-256，和内容缓存里的 blob 用同一套地址。
//! tree 与检查点的字节带 8 字节类型前缀，避免同一段字节被当成别的对象。

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::messages::{BlobId, Epoch, PlayerId, RegionKey, Signature};

/// tree 对象的类型前缀。
pub const TREE_MAGIC: [u8; 8] = *b"RNTREE01";
/// 检查点对象的类型前缀。
pub const CHECKPOINT_MAGIC: [u8; 8] = *b"RNCHKPT2";

#[derive(Debug)]
pub enum ObjectError {
    Encode(postcard::Error),
    Decode(postcard::Error),
    BadMagic {
        expected: [u8; 8],
        got: Vec<u8>,
    },
}

impl fmt::Display for ObjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encode(e) => write!(f, "对象编码失败：{e}"),
            Self::Decode(e) => write!(f, "对象解码失败：{e}"),
            Self::BadMagic { expected, got } => write!(
                f,
                "对象类型前缀不匹配：期望 {:?}，得到 {:?}",
                String::from_utf8_lossy(&expected[..]),
                String::from_utf8_lossy(got)
            ),
        }
    }
}

impl std::error::Error for ObjectError {}

/// 区块坐标，世界坐标，单位区块。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ChunkPos {
    pub x: i32,
    pub z: i32,
}

/// 区域清单里的一项：区块快照 blob 与它的 Zobrist 区块摘要。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeEntry {
    pub chunk: ChunkPos,
    pub blob: BlobId,
    /// 区块方块状态的 Zobrist 摘要，用于定位差异；不是内容的 SHA-256。
    pub state: [u8; 32],
}

/// 区域清单对象。内容寻址；编码前按区块坐标排序。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tree {
    pub region: RegionKey,
    pub chunks: Vec<TreeEntry>,
}

impl Tree {
    /// 规范编码：类型前缀 + postcard。
    pub fn to_bytes(&self) -> Result<Vec<u8>, ObjectError> {
        let mut chunks = self.chunks.clone();
        chunks.sort_by_key(|entry| (entry.chunk.x, entry.chunk.z));
        let canonical = Self {
            region: self.region,
            chunks,
        };
        let mut bytes = Vec::from(TREE_MAGIC);
        bytes.extend_from_slice(&postcard::to_allocvec(&canonical).map_err(ObjectError::Encode)?);
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ObjectError> {
        let payload = strip_magic(bytes, TREE_MAGIC)?;
        postcard::from_bytes(payload).map_err(ObjectError::Decode)
    }

    pub fn id(&self) -> Result<BlobId, ObjectError> {
        Ok(BlobId(sha256(&self.to_bytes()?)))
    }
}

/// 区域检查点（commit）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub region: RegionKey,
    pub epoch: Epoch,
    pub tick: u64,
    /// 第一个父检查点是推进前的 tip；合并提交的第二个父是并入的 tip。
    pub parents: Vec<BlobId>,
    /// 最新 tree 对象的 id。
    pub tree: BlobId,
    /// 该 tick 的区域 Zobrist 摘要，用于快速比较。
    pub state_hash: [u8; 32],
    pub created_ms: u64,
    pub author: PlayerId,
    /// 作者签这个检查点时用的长期身份公钥；签名覆盖该字段，接收方据此验签。
    pub author_pubkey: [u8; 32],
    pub sig: Signature,
}

/// 检查点签名覆盖的字段：除 `sig` 外的全部字段按 postcard 编码，前面加域分隔前缀。
const CHECKPOINT_SIGN_DOMAIN: &[u8] = b"radionoise-checkpoint\0";

impl Checkpoint {
    /// 签名覆盖的字节。`sig` 不在里面，签名者可以先算它再填签名。
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = CHECKPOINT_SIGN_DOMAIN.to_vec();
        let fields = (
            self.region,
            self.epoch,
            self.tick,
            &self.parents,
            self.tree,
            self.state_hash,
            self.created_ms,
            self.author,
            self.author_pubkey,
        );
        out.extend_from_slice(&postcard::to_allocvec(&fields).expect("checkpoint signing fields encode"));
        out
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, ObjectError> {
        let mut bytes = Vec::from(CHECKPOINT_MAGIC);
        bytes.extend_from_slice(&postcard::to_allocvec(self).map_err(ObjectError::Encode)?);
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ObjectError> {
        let payload = strip_magic(bytes, CHECKPOINT_MAGIC)?;
        postcard::from_bytes(payload).map_err(ObjectError::Decode)
    }

    pub fn id(&self) -> Result<BlobId, ObjectError> {
        Ok(BlobId(sha256(&self.to_bytes()?)))
    }
}

fn strip_magic<'a>(bytes: &'a [u8], expected: [u8; 8]) -> Result<&'a [u8], ObjectError> {
    let Some((magic, payload)) = bytes.split_at_checked(expected.len()) else {
        return Err(ObjectError::BadMagic {
            expected,
            got: bytes.to_vec(),
        });
    };
    if magic != expected {
        return Err(ObjectError::BadMagic {
            expected,
            got: magic.to_vec(),
        });
    }
    Ok(payload)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZERO_SIG: Signature = Signature([0u8; 64]);

    fn entry(x: i32, z: i32, blob: u8, state: u8) -> TreeEntry {
        TreeEntry {
            chunk: ChunkPos { x, z },
            blob: BlobId([blob; 32]),
            state: [state; 32],
        }
    }

    fn tree() -> Tree {
        Tree {
            region: RegionKey { x: 1, z: -2 },
            chunks: vec![entry(2, 0, 2, 2), entry(0, 1, 1, 1), entry(0, 0, 0, 0)],
        }
    }

    fn checkpoint() -> Checkpoint {
        Checkpoint {
            region: RegionKey { x: 1, z: -2 },
            epoch: 3,
            tick: 1200,
            parents: vec![BlobId([7; 32])],
            tree: BlobId([9; 32]),
            state_hash: [5; 32],
            created_ms: 1_700_000_000_000,
            author: PlayerId([4; 16]),
            author_pubkey: [3; 32],
            sig: ZERO_SIG,
        }
    }

    #[test]
    fn tree_id_ignores_entry_order() {
        let mut reversed = tree();
        reversed.chunks.reverse();
        assert_eq!(
            tree().to_bytes().unwrap(),
            reversed.to_bytes().unwrap()
        );
        assert_eq!(tree().id().unwrap(), reversed.id().unwrap());
    }

    #[test]
    fn tree_id_changes_with_content() {
        let mut changed = tree();
        changed.chunks[0].state = [9; 32];
        assert_ne!(tree().id().unwrap(), changed.id().unwrap());

        let mut replaced = tree();
        replaced.chunks[0].blob = BlobId([8; 32]);
        assert_ne!(tree().id().unwrap(), replaced.id().unwrap());
    }

    #[test]
    fn tree_roundtrip() {
        let bytes = tree().to_bytes().unwrap();
        let decoded = Tree::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.to_bytes().unwrap(), bytes);
        assert_eq!(decoded.id().unwrap(), tree().id().unwrap());
        assert_eq!(&bytes[..8], &TREE_MAGIC);
    }

    #[test]
    fn checkpoint_id_covers_parents_and_tree() {
        let base = checkpoint();
        let mut other_parent = checkpoint();
        other_parent.parents = vec![BlobId([6; 32])];
        assert_ne!(base.id().unwrap(), other_parent.id().unwrap());

        let mut other_tree = checkpoint();
        other_tree.tree = BlobId([1; 32]);
        assert_ne!(base.id().unwrap(), other_tree.id().unwrap());
    }

    #[test]
    fn checkpoint_roundtrip() {
        let bytes = checkpoint().to_bytes().unwrap();
        assert_eq!(Checkpoint::from_bytes(&bytes).unwrap(), checkpoint());
    }

    #[test]
    fn signing_bytes_ignore_the_signature_and_cover_the_fields() {
        let base = checkpoint();
        let mut signed = checkpoint();
        signed.sig = radionoise_wire_test_signature();
        assert_eq!(base.signing_bytes(), signed.signing_bytes());
        let mut other = checkpoint();
        other.tick += 1;
        assert_ne!(base.signing_bytes(), other.signing_bytes());
        let mut other = checkpoint();
        other.author.0[0] ^= 1;
        assert_ne!(base.signing_bytes(), other.signing_bytes());
        let mut other = checkpoint();
        other.author_pubkey[0] ^= 1;
        assert_ne!(base.signing_bytes(), other.signing_bytes());
    }

    #[test]
    fn an_old_checkpoint_prefix_is_rejected() {
        let mut bytes = checkpoint().to_bytes().unwrap();
        bytes[..8].copy_from_slice(b"RNCHKPT1");
        assert!(matches!(
            Checkpoint::from_bytes(&bytes),
            Err(ObjectError::BadMagic { .. })
        ));
    }

    fn radionoise_wire_test_signature() -> Signature {
        Signature([9; 64])
    }

    #[test]
    fn magic_mismatch_is_rejected() {
        let tree_bytes = tree().to_bytes().unwrap();
        assert!(matches!(
            Checkpoint::from_bytes(&tree_bytes),
            Err(ObjectError::BadMagic { .. })
        ));
        let checkpoint_bytes = checkpoint().to_bytes().unwrap();
        assert!(matches!(
            Tree::from_bytes(&checkpoint_bytes),
            Err(ObjectError::BadMagic { .. })
        ));
        assert!(matches!(
            Tree::from_bytes(b"RN"),
            Err(ObjectError::BadMagic { .. })
        ));
    }
}
