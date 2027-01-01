//! 单测用的宿主：把发出去的消息记下来。
use std::collections::{HashMap, HashSet};

use radionoise_wire::messages::{BlobId, Channel, Message, RegionKey};

use crate::host::Host;

pub struct MockHost {
    sent: Vec<(Channel, u32, Message)>,
    clock: u64,
    cache: Vec<(BlobId, Vec<u8>)>,
    wal: Vec<u8>,
    wal_flushes: usize,
    chunks: HashMap<BlobId, Vec<u8>>,
    state_hash: Option<[u8; 32]>,
    digest_counts: HashMap<RegionKey, (u64, u64, u64, u64)>,
}

impl Default for MockHost {
    fn default() -> Self {
        Self {
            sent: Vec::new(),
            clock: 0,
            cache: Vec::new(),
            wal: Vec::new(),
            wal_flushes: 0,
            chunks: HashMap::new(),
            state_hash: Some([0; 32]),
            digest_counts: HashMap::new(),
        }
    }
}

impl MockHost {
    pub fn sent(&self) -> &[(Channel, u32, Message)] {
        &self.sent
    }

    pub fn take_sent(&mut self) -> Vec<(Channel, u32, Message)> {
        std::mem::take(&mut self.sent)
    }

    pub fn cached(&self) -> &[(BlobId, Vec<u8>)] {
        &self.cache
    }

    pub fn seed_cache(&mut self, blob: BlobId, data: Vec<u8>) {
        self.cache.push((blob, data));
    }

    /// 把假时钟拨到指定毫秒；下次 `now_ms` 返回 `clock + 1`。
    pub fn set_clock(&mut self, clock: u64) {
        self.clock = clock;
    }

    /// 让宿主给不出区域摘要（真实客户端还没有内核摘要时就是这样）。
    pub fn set_state_hash(&mut self, state_hash: Option<[u8; 32]>) {
        self.state_hash = state_hash;
    }

    pub fn set_digest_counts(&mut self, region: RegionKey, counts: (u64, u64, u64, u64)) {
        self.digest_counts.insert(region, counts);
    }

    pub fn wal_flushes(&self) -> usize {
        self.wal_flushes
    }

    pub fn wal(&self) -> &[u8] {
        &self.wal
    }

    pub fn set_wal(&mut self, bytes: Vec<u8>) {
        self.wal = bytes;
    }

    pub fn seed_chunk(&mut self, id: BlobId, data: Vec<u8>) {
        if crate::cache::sha256(&data) == id.0 {
            self.chunks.insert(id, data);
        }
    }

    pub fn chunk(&self, id: &BlobId) -> Option<&[u8]> {
        self.chunks.get(id).map(Vec::as_slice)
    }

    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }
}

impl Host for MockHost {
    fn send(&mut self, channel: Channel, corr_id: u32, message: Message) {
        self.sent.push((channel, corr_id, message));
    }

    fn now_ms(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }

    fn random(&mut self, out: &mut [u8]) {
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = index as u8;
        }
    }

    fn state_hash(&mut self, _region: RegionKey) -> Option<[u8; 32]> {
        self.state_hash
    }

    fn digest_counts(&mut self, region: RegionKey) -> (u64, u64, u64, u64) {
        self.digest_counts.get(&region).copied().unwrap_or((0, 0, 0, 0))
    }

    fn cache_load(&mut self) -> Vec<BlobId> {
        // 模拟宿主：读盘时核对内容，坏条目丢掉。
        self.cache
            .retain(|(blob, data)| crate::cache::sha256(data) == blob.0);
        self.cache.iter().map(|(blob, _)| *blob).collect()
    }

    fn cache_store(&mut self, blob: BlobId, data: &[u8]) {
        self.cache.retain(|(cached, _)| *cached != blob);
        self.cache.push((blob, data.to_vec()));
    }

    fn cache_remove(&mut self, blob: BlobId) {
        self.cache.retain(|(cached, _)| *cached != blob);
    }

    fn cache_read(&mut self, blob: BlobId) -> Vec<u8> {
        self.cache
            .iter()
            .find(|(cached, data)| *cached == blob && crate::cache::sha256(data) == blob.0)
            .map(|(_, data)| data.clone())
            .unwrap_or_default()
    }

    fn wal_load(&mut self) -> Vec<u8> {
        self.wal.clone()
    }

    fn wal_append(&mut self, bytes: &[u8]) {
        self.wal.extend_from_slice(bytes);
    }

    fn wal_flush(&mut self) {
        self.wal_flushes += 1;
    }

    fn wal_rewrite(&mut self, bytes: &[u8]) {
        self.wal = bytes.to_vec();
    }

    fn chunk_has(&mut self, id: BlobId) -> bool {
        self.chunks.contains_key(&id)
    }

    fn chunk_load(&mut self, id: BlobId) -> Vec<u8> {
        self.chunks.get(&id).cloned().unwrap_or_default()
    }

    fn chunk_store(&mut self, id: BlobId, data: &[u8]) {
        if crate::cache::sha256(data) == id.0 {
            self.chunks.insert(id, data.to_vec());
        }
    }

    fn chunk_prune(&mut self) {
        let mut referenced: HashSet<BlobId> = HashSet::new();
        for (_, data) in &self.cache {
            for part in radionoise_wire::chunking::split(
                data,
                radionoise_wire::chunking::Chunking::DEFAULT,
            ) {
                referenced.insert(BlobId(crate::cache::sha256(part)));
            }
        }
        self.chunks.retain(|id, _| referenced.contains(id));
    }
}
