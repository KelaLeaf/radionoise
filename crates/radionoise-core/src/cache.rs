//! 内容寻址缓存：写前校验、清单差集、removed 回收、清单摘要。
use std::collections::{HashMap, HashSet};

use radionoise_wire::messages::{BlobEntry, BlobId, ManifestResp, Signature};
use sha2::{Digest, Sha256};

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// 缓存超预算时的淘汰计划：只挑没有被引用、且写入时间早于 `now_ms - min_age_ms` 的对象，
/// 从最旧的开始，直到总字节降到预算内。`entries` 是 `(id, 字节数, 修改时间毫秒)`；
/// `referenced` 里的对象永不淘汰。被引用的内容本身超过预算时返回空列表，由调用方保留并告警。
pub fn eviction_plan(
    entries: &[(BlobId, u64, u64)],
    referenced: &HashSet<BlobId>,
    budget: u64,
    now_ms: u64,
    min_age_ms: u64,
) -> Vec<BlobId> {
    let mut total: u64 = entries.iter().map(|(_, bytes, _)| *bytes).sum();
    if total <= budget {
        return Vec::new();
    }
    let cutoff = now_ms.saturating_sub(min_age_ms);
    let mut candidates: Vec<(u64, [u8; 32], u64)> = entries
        .iter()
        .filter(|(id, _, modified)| !referenced.contains(id) && *modified <= cutoff)
        .map(|(id, bytes, modified)| (*modified, id.0, *bytes))
        .collect();
    candidates.sort_unstable_by(|left, right| (left.0, left.1).cmp(&(right.0, right.1)));
    let mut plan = Vec::new();
    for (_, id, bytes) in candidates {
        if total <= budget {
            break;
        }
        plan.push(BlobId(id));
        total = total.saturating_sub(bytes);
    }
    plan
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

#[derive(Clone, Debug, Default)]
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
            sig: Signature([0; 64]),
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

    fn blob(id: u8) -> BlobId {
        BlobId([id; 32])
    }

    fn referenced(ids: &[u8]) -> HashSet<BlobId> {
        ids.iter().map(|id| blob(*id)).collect()
    }

    #[test]
    fn eviction_plan_takes_unreferenced_oldest_first_until_under_budget() {
        let entries = vec![
            (blob(1), 100, 500),
            (blob(2), 100, 100),
            (blob(3), 100, 300),
            (blob(4), 100, 200),
        ];
        // 总 400，预算 250：先淘汰最旧的未引用 2，再淘汰 4，到这里总字节 200 已经够了。
        let plan = eviction_plan(&entries, &referenced(&[1]), 250, 1_000, 0);
        assert_eq!(plan, vec![blob(2), blob(4)]);
        // 同样的对象都被引用时，即使超出预算也不淘汰。
        let plan = eviction_plan(&entries, &referenced(&[1, 2, 3, 4]), 250, 1_000, 0);
        assert!(plan.is_empty());
        // 预算够时不动。
        assert!(eviction_plan(&entries, &HashSet::new(), 400, 1_000, 0).is_empty());
    }

    #[test]
    fn eviction_plan_ties_break_by_id_and_only_removes_enough() {
        let entries = vec![
            (blob(9), 50, 100),
            (blob(4), 50, 100),
            (blob(7), 50, 100),
        ];
        // 总 150、预算 100：只淘汰一条，同时间戳按 id 字节序先淘汰 4。
        let plan = eviction_plan(&entries, &HashSet::new(), 100, 1_000, 0);
        assert_eq!(plan, vec![blob(4)]);
        let plan = eviction_plan(&entries, &HashSet::new(), 0, 1_000, 0);
        assert_eq!(plan, vec![blob(4), blob(7), blob(9)]);
    }

    #[test]
    fn eviction_plan_stops_when_only_referenced_content_is_over_budget() {
        let entries = vec![
            (blob(1), 300, 10),
            (blob(2), 300, 20),
            (blob(3), 100, 30),
        ];
        // 总 700、预算 500：只能删 3，之后仍有 600（全是被引用的 1 与 2）。
        let plan = eviction_plan(&entries, &referenced(&[1, 2]), 500, 1_000, 0);
        assert_eq!(plan, vec![blob(3)]);
    }

    #[test]
    fn eviction_plan_keeps_young_objects_until_their_grace_ends() {
        let entries = vec![
            (blob(1), 300, 900),
            (blob(2), 300, 950),
            (blob(3), 100, 100),
        ];
        // 总 700、预算 500：只有 3 超过了 200 毫秒的保留期，1 与 2 还太新。
        let plan = eviction_plan(&entries, &HashSet::new(), 500, 1_000, 200);
        assert_eq!(plan, vec![blob(3)]);
        let plan = eviction_plan(&entries, &HashSet::new(), 500, 1_000, 50);
        assert_eq!(plan, vec![blob(3), blob(1)]);
        // 都还在保留期内时即使超预算也不淘汰。
        let fresh = vec![(blob(1), 300, 900), (blob(2), 300, 950)];
        assert!(eviction_plan(&fresh, &HashSet::new(), 500, 1_000, 200).is_empty());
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
