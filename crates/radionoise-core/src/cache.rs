//! 内容寻址缓存：写前校验、清单差集、removed 回收、清单摘要。
use std::collections::HashMap;

use radionoise_wire::messages::{BlobEntry, BlobId, ManifestResp};
use sha2::{Digest, Sha256};

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CacheError {
    HashMismatch {
        blob: BlobId,
        expected: [u8; 32],
        actual: [u8; 32],
    },
    SizeMismatch {
        blob: BlobId,
        expected: usize,
        actual: usize,
    },
}

#[derive(Clone, Debug)]
struct Entry {
    hash: [u8; 32],
}

#[derive(Default)]
pub struct ContentCache {
    entries: HashMap<BlobId, Entry>,
}

impl ContentCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn contains(&self, blob: &BlobId) -> bool {
        self.entries.contains_key(blob)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 按 BlobId 字节序排好的 id 列表。
    pub fn ids(&self) -> Vec<BlobId> {
        let mut ids: Vec<BlobId> = self.entries.keys().copied().collect();
        ids.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        ids
    }

    /// 算内容摘要并核对后再写入；组件只留元数据，内容由宿主保存。校验不过时缓存不变。
    pub fn insert(
        &mut self,
        blob: BlobId,
        expected_hash: [u8; 32],
        data: &[u8],
    ) -> Result<(), CacheError> {
        let actual = sha256(data);
        if actual != expected_hash {
            return Err(CacheError::HashMismatch {
                blob,
                expected: expected_hash,
                actual,
            });
        }
        self.entries.insert(blob, Entry { hash: expected_hash });
        Ok(())
    }

    /// 宿主已经从磁盘校验过的 blob：只记 id，不在组件里保留内容。
    pub fn seed(&mut self, blob: BlobId) {
        self.entries.insert(blob, Entry { hash: blob.0 });
    }

    /// 带大小校验的写入，给带 size 字段的清单条目用。
    pub fn insert_entry(&mut self, entry: &BlobEntry, data: &[u8]) -> Result<(), CacheError> {
        if data.len() != entry.size as usize {
            return Err(CacheError::SizeMismatch {
                blob: entry.blob,
                expected: entry.size as usize,
                actual: data.len(),
            });
        }
        self.insert(entry.blob, entry.hash, data)
    }

    pub fn remove(&mut self, blob: &BlobId) -> bool {
        self.entries.remove(blob).is_some()
    }

    /// 清单里有、缓存里没有的 blob。按 logic、assets、data 的顺序，去重。
    pub fn missing(&self, manifest: &ManifestResp) -> Vec<BlobId> {
        let mut missing = Vec::new();
        for blob in manifest
            .logic
            .iter()
            .map(|entry| entry.blob)
            .chain(manifest.assets.iter().map(|entry| entry.blob))
            .chain(manifest.data.iter().map(|entry| entry.blob))
        {
            if !self.entries.contains_key(&blob) && !missing.contains(&blob) {
                missing.push(blob);
            }
        }
        missing
    }

    /// 按服务端的 removed 列表回收，返回删掉的条数。
    pub fn gc(&mut self, removed: &[BlobId]) -> usize {
        let before = self.entries.len();
        for blob in removed {
            self.entries.remove(blob);
        }
        before - self.entries.len()
    }

    /// 清单摘要：按 BlobId 字节序排序，依次喂入 blob 与 hash，再做 SHA-256。
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        for blob in self.ids() {
            hasher.update(blob.0);
            hasher.update(self.entries[&blob].hash);
        }
        hasher.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use radionoise_wire::messages::{LogicEntry, Signature};

    fn entry(blob: [u8; 32], data: &[u8]) -> BlobEntry {
        BlobEntry {
            blob: BlobId(blob),
            size: data.len() as u32,
            hash: sha256(data),
            sig: Signature([0; 64]),
        }
    }

    fn manifest(assets: Vec<BlobEntry>, logic: Vec<LogicEntry>) -> ManifestResp {
        ManifestResp {
            logic,
            assets,
            data: Vec::new(),
            removed: Vec::new(),
        }
    }

    #[test]
    fn insert_verifies_hash_and_stores() {
        let data = b"hello".to_vec();
        let expected = sha256(&data);
        let mut cache = ContentCache::new();
        cache.insert(BlobId([1; 32]), expected, &data).unwrap();
        assert!(cache.contains(&BlobId([1; 32])));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn tampered_data_is_not_stored() {
        let good = b"hello".to_vec();
        let expected = sha256(&good);
        let mut cache = ContentCache::new();
        let err = cache
            .insert(BlobId([1; 32]), expected, b"hell0")
            .unwrap_err();
        assert!(matches!(err, CacheError::HashMismatch { .. }));
        assert!(cache.is_empty());
    }

    #[test]
    fn size_mismatch_is_rejected() {
        let data = b"hello".to_vec();
        let mut e = entry([2; 32], &data);
        e.size = 99;
        let mut cache = ContentCache::new();
        let err = cache.insert_entry(&e, &data).unwrap_err();
        assert!(matches!(err, CacheError::SizeMismatch { .. }));
        assert!(cache.is_empty());
        e.size = data.len() as u32;
        cache.insert_entry(&e, &data).unwrap();
        assert!(cache.contains(&BlobId([2; 32])));
    }

    #[test]
    fn seed_only_records_metadata() {
        let mut cache = ContentCache::new();
        cache.seed(BlobId([4; 32]));
        assert!(cache.contains(&BlobId([4; 32])));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn missing_is_ordered_and_deduped() {
        let a = entry([1; 32], b"a");
        let b = entry([2; 32], b"b");
        let c = entry([3; 32], b"c");
        let logic = LogicEntry {
            logic_id: "radionoise:core".into(),
            blob: BlobId([1; 32]),
            abi: 1,
            hash: a.hash,
            sig: Signature([0; 64]),
        };
        let mut cache = ContentCache::new();
        cache.insert_entry(&b, b"b").unwrap();
        let resp = manifest(vec![b.clone(), c.clone(), b.clone()], vec![logic]);
        assert_eq!(
            cache.missing(&resp),
            vec![BlobId([1; 32]), BlobId([3; 32])]
        );
    }

    #[test]
    fn gc_removes_listed_blobs() {
        let mut cache = ContentCache::new();
        for i in 1..=3u8 {
            let data = vec![i; 4];
            cache.insert(BlobId([i; 32]), sha256(&data), &data).unwrap();
        }
        assert_eq!(cache.gc(&[BlobId([1; 32]), BlobId([9; 32])]), 1);
        assert_eq!(cache.len(), 2);
        assert!(!cache.contains(&BlobId([1; 32])));
    }

    fn fill(cache: &mut ContentCache, ids: &[u8]) {
        for &i in ids {
            let data = vec![i; 3];
            cache.insert(BlobId([i; 32]), sha256(&data), &data).unwrap();
        }
    }

    #[test]
    fn digest_ignores_insertion_order() {
        let mut a = ContentCache::new();
        let mut b = ContentCache::new();
        fill(&mut a, &[1, 2]);
        fill(&mut b, &[2, 1]);
        assert_eq!(a.digest(), b.digest());
        b.gc(&[BlobId([1; 32])]);
        assert_ne!(a.digest(), b.digest());
    }
}
