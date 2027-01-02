//! 区域检查点图：已知检查点、tip 与缺的父记录。

use std::collections::{HashMap, HashSet};
use std::fmt;

use radionoise_wire::checkpoint::{Checkpoint, ChunkPos, ObjectError, Tree, TreeEntry};
use radionoise_wire::messages::{
    BlobId, CheckpointMark, Epoch, PlayerId, RegionKey, Signature, StateDelta,
};

use crate::cache::sha256;

/// 默认的检查点间隔（tick）。按 20 tick/s 算是 30 秒。
pub const DEFAULT_CHECKPOINT_INTERVAL: u64 = 600;

/// 区域状态对象的索引。对象本身都在内容缓存里，这里只记检查点关系。
#[derive(Default)]
pub struct CheckpointGraph {
    checkpoints: HashMap<BlobId, Checkpoint>,
    trees: HashMap<BlobId, Vec<TreeEntry>>,
    tips: HashSet<BlobId>,
    missing: HashSet<BlobId>,
}

impl CheckpointGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn checkpoint(&self, id: BlobId) -> Option<&Checkpoint> {
        self.checkpoints.get(&id)
    }

    /// 已收到的 tree 对象里的区块清单。
    pub fn tree_entries(&self, tree: BlobId) -> Option<&[TreeEntry]> {
        self.trees.get(&tree).map(Vec::as_slice)
    }

    /// 找一个匹配 region/epoch/tick 且 tree 已收到的检查点，用它的区块清单做增量基线。
    pub fn state_at(&self, region: RegionKey, epoch: Epoch, tick: u64) -> Option<&[TreeEntry]> {
        self.checkpoints
            .values()
            .find(|checkpoint| {
                checkpoint.region == region
                    && checkpoint.epoch == epoch
                    && checkpoint.tick == tick
                    && self.trees.contains_key(&checkpoint.tree)
            })
            .and_then(|checkpoint| self.trees.get(&checkpoint.tree).map(Vec::as_slice))
    }

    /// 有匹配区域、epoch、tick 的检查点，但它的 tree 还没收到。
    pub fn waiting_tree(&self, region: RegionKey, epoch: Epoch, tick: u64) -> bool {
        self.checkpoints.values().any(|checkpoint| {
            checkpoint.region == region
                && checkpoint.epoch == epoch
                && checkpoint.tick == tick
                && !self.trees.contains_key(&checkpoint.tree)
        })
    }

    /// 某个区域某个 epoch 的检查点清单，按 tick 从大到小。
    pub fn marks(&self, region: RegionKey, epoch: Epoch) -> Vec<CheckpointMark> {
        self.history(region, epoch)
            .into_iter()
            .map(|(_, tick, state_hash, _)| CheckpointMark {
                tick,
                hash: state_hash,
            })
            .collect()
    }

    /// 某个区域某个 epoch 的检查点：id、tick、区域摘要、tree，按 tick 从大到小。
    pub fn history(
        &self,
        region: RegionKey,
        epoch: Epoch,
    ) -> Vec<(BlobId, u64, [u8; 32], BlobId)> {
        let mut items: Vec<_> = self
            .checkpoints
            .iter()
            .filter(|(_, checkpoint)| checkpoint.region == region && checkpoint.epoch == epoch)
            .map(|(id, checkpoint)| (*id, checkpoint.tick, checkpoint.state_hash, checkpoint.tree))
            .collect();
        items.sort_by_key(|(id, tick, _, _)| (std::cmp::Reverse(*tick), id.0));
        items
    }

    pub fn tips(&self) -> Vec<BlobId> {
        let mut ids: Vec<BlobId> = self.tips.iter().copied().collect();
        ids.sort_by_key(|id| id.0);
        ids
    }

    /// 某个区域已知检查点里最新的 tick；没有记过的检查点时返回 `None`。
    pub fn latest_tick(&self, region: RegionKey) -> Option<u64> {
        self.checkpoints
            .values()
            .filter(|checkpoint| checkpoint.region == region)
            .map(|checkpoint| checkpoint.tick)
            .max()
    }

    /// 某区域某 epoch 已知检查点的最大 tick；没有记录时返回 `None`。
    pub fn latest_tick_for(&self, region: RegionKey, epoch: Epoch) -> Option<u64> {
        self.checkpoints
            .values()
            .filter(|checkpoint| checkpoint.region == region && checkpoint.epoch == epoch)
            .map(|checkpoint| checkpoint.tick)
            .max()
    }

    /// 还缺的父检查点 id。
    /// 会话快照用的最新 tip：每个 `(region, epoch)` 留 tick 最大的 tip 检查点，带它的 tree 条目。
    /// 按区域与 epoch 排序，保证同样的状态得到同样的字节。更早的检查点与历史不在这里。
    pub fn snapshot_tips(&self) -> Vec<(Checkpoint, Option<Vec<TreeEntry>>)> {
        let mut latest: HashMap<(RegionKey, Epoch), (Checkpoint, Option<Vec<TreeEntry>>)> =
            HashMap::new();
        for id in &self.tips {
            let Some(checkpoint) = self.checkpoints.get(id) else {
                continue;
            };
            let tree = self.trees.get(&checkpoint.tree).cloned();
            let key = (checkpoint.region, checkpoint.epoch);
            let replace = match latest.get(&key) {
                Some((known, _)) => {
                    (checkpoint.tick, checkpoint.created_ms, id.0)
                        > (known.tick, known.created_ms, known.id().map_or([0; 32], |id| id.0))
                }
                None => true,
            };
            if replace {
                latest.insert(key, (checkpoint.clone(), tree));
            }
        }
        let mut items: Vec<_> = latest.into_iter().map(|(_, item)| item).collect();
        items.sort_by_key(|(checkpoint, _)| (checkpoint.region.x, checkpoint.region.z, checkpoint.epoch));
        items
    }

    /// 从会话快照恢复最新 tip。检查点按内容重新算 id，tree 条目按原样放回；更早的历史不在。
    pub fn restore_tips(&mut self, items: Vec<(Checkpoint, Option<Vec<TreeEntry>>)>) {
        for (checkpoint, tree) in items {
            let Ok(id) = checkpoint.id() else {
                continue;
            };
            if let Some(entries) = tree {
                self.trees.insert(checkpoint.tree, entries);
            }
            self.checkpoints.insert(id, checkpoint);
            self.tips.insert(id);
        }
    }

    pub fn missing(&self) -> Vec<BlobId> {
        let mut ids: Vec<BlobId> = self.missing.iter().copied().collect();
        ids.sort_by_key(|id| id.0);
        ids
    }

    pub fn len(&self) -> usize {
        self.checkpoints.len()
    }

    pub fn is_empty(&self) -> bool {
        self.checkpoints.is_empty()
    }

    /// 合并一批 tip。返回还要去取的对象：缺失的父检查点、新 tip 指向的 tree。
    pub fn insert_tips(&mut self, region: RegionKey, tips: &[Checkpoint]) -> Vec<BlobId> {
        let mut wanted = Vec::new();
        for tip in tips {
            if tip.region != region {
                continue;
            }
            let Ok(id) = tip.id() else {
                continue;
            };
            if self.checkpoints.contains_key(&id) {
                continue;
            }
            wanted.push(tip.tree);
            wanted.extend(self.insert_checkpoint(tip.clone(), id));
        }
        wanted.retain(|id| !self.checkpoints.contains_key(id));
        dedupe(wanted)
    }

    /// 一个 blob 刚收完。认出是检查点或 tree 就并入图，返回还要取的对象。
    pub fn ingest_blob(
        &mut self,
        blob: BlobId,
        data: &[u8],
        focus: Option<ChunkPos>,
    ) -> Vec<BlobId> {
        if sha256(data) != blob.0 {
            return Vec::new();
        }
        if let Ok(checkpoint) = Checkpoint::from_bytes(data) {
            let Ok(id) = checkpoint.id() else {
                return Vec::new();
            };
            if id != blob || self.checkpoints.contains_key(&blob) {
                return Vec::new();
            }
            let tree = checkpoint.tree;
            let mut wanted = self.insert_checkpoint(checkpoint, blob);
            wanted.push(tree);
            return dedupe(wanted);
        }
        if let Ok(tree) = Tree::from_bytes(data)
            && tree.id().ok() == Some(blob)
        {
            let mut entries = tree.chunks;
            self.trees.insert(blob, entries.clone());
            if let Some(focus) = focus {
                entries.sort_by_key(|entry| {
                    let dx = i64::from(entry.chunk.x) - i64::from(focus.x);
                    let dz = i64::from(entry.chunk.z) - i64::from(focus.z);
                    (dx * dx + dz * dz, entry.chunk.x, entry.chunk.z)
                });
            }
            return dedupe(entries.into_iter().map(|entry| entry.blob).collect());
        }
        Vec::new()
    }

    fn insert_checkpoint(&mut self, checkpoint: Checkpoint, id: BlobId) -> Vec<BlobId> {
        let mut wanted = Vec::new();
        for parent in &checkpoint.parents {
            self.tips.remove(parent);
            if !self.checkpoints.contains_key(parent) {
                self.missing.insert(*parent);
                wanted.push(*parent);
            }
        }
        self.missing.remove(&id);
        let has_child = self
            .checkpoints
            .values()
            .any(|known| known.parents.contains(&id));
        self.checkpoints.insert(id, checkpoint);
        if !has_child {
            self.tips.insert(id);
        }
        wanted
    }
}

/// 检查点保留策略。`recent` 按区域计最近多少个检查点，`hourly` 每小时留 tick 最大的一个，
/// `fixed` 与 `safe` 里的 id 无条件保留。区域当前最新的 tip 也保留。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetentionPolicy {
    pub recent: usize,
    pub hourly: bool,
    /// 固定点（玩家标记或里程碑）。
    pub fixed: Vec<BlobId>,
    /// 破坏性操作前留下的安全快照。
    pub safe: Vec<BlobId>,
}

/// 一次回收从图里删掉的检查点与 tree。缓存里的对象是否删除由调用方决定。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    pub checkpoints: Vec<BlobId>,
    pub trees: Vec<BlobId>,
}

const HOUR_MS: u64 = 3_600_000;

impl RetentionPolicy {
    /// 选出保留的根：每个区域最新的 tip、固定点与安全快照里已知的、最近 `recent` 个、
    /// `hourly` 开启时每小时里 tick 最大的一个。祖先不在这里返回，由 `CheckpointGraph::retain` 补上。
    pub fn select(&self, graph: &CheckpointGraph) -> Vec<BlobId> {
        let mut keep: HashSet<BlobId> = HashSet::new();
        for id in self.fixed.iter().chain(self.safe.iter()) {
            if graph.checkpoints.contains_key(id) {
                keep.insert(*id);
            }
        }
        // 每个区域最新的 tip：tick 大者优先，tick 相同取 created_ms 大的，再相同取 id 小的。
        let mut latest: HashMap<RegionKey, (BlobId, u64, u64)> = HashMap::new();
        for id in &graph.tips {
            let Some(checkpoint) = graph.checkpoints.get(id) else {
                continue;
            };
            let candidate = (*id, checkpoint.tick, checkpoint.created_ms);
            match latest.get(&checkpoint.region) {
                Some(&(known, tick, created))
                    if (tick, created, std::cmp::Reverse(known.0))
                        >= (candidate.1, candidate.2, std::cmp::Reverse(candidate.0.0)) => {}
                _ => {
                    latest.insert(checkpoint.region, candidate);
                }
            }
        }
        for (id, _, _) in latest.values() {
            keep.insert(*id);
        }
        // 每个区域按 tick 取最近的若干个检查点。
        let mut by_region: HashMap<RegionKey, Vec<(BlobId, u64, u64)>> = HashMap::new();
        for (id, checkpoint) in &graph.checkpoints {
            by_region
                .entry(checkpoint.region)
                .or_default()
                .push((*id, checkpoint.tick, checkpoint.created_ms));
        }
        for mut items in by_region.into_values() {
            items.sort_by_key(|(id, tick, created)| {
                (std::cmp::Reverse(*tick), std::cmp::Reverse(*created), id.0)
            });
            for (id, _, _) in items.iter().take(self.recent) {
                keep.insert(*id);
            }
            if self.hourly {
                let mut buckets: HashMap<u64, (BlobId, u64)> = HashMap::new();
                for (id, tick, created) in &items {
                    let hour = *created / HOUR_MS;
                    match buckets.get(&hour) {
                        Some(&(known, known_tick))
                            if (known_tick, std::cmp::Reverse(known.0))
                                >= (*tick, std::cmp::Reverse(id.0)) => {}
                        _ => {
                            buckets.insert(hour, (*id, *tick));
                        }
                    }
                }
                for (id, _) in buckets.into_values() {
                    keep.insert(id);
                }
            }
        }
        let mut ids: Vec<BlobId> = keep.into_iter().collect();
        ids.sort_by_key(|id| id.0);
        ids
    }
}

impl CheckpointGraph {
    /// 按策略回收：留下选中的根以及从它们沿 parents 能够走到的检查点，其余检查点和只被它们
    /// 引用的 tree 记录从图里删掉。返回删掉的对象 id，调用方据此清理缓存。
    pub fn retain(&mut self, policy: &RetentionPolicy) -> Pruned {
        let mut kept: HashSet<BlobId> = HashSet::new();
        let mut stack = policy.select(self);
        while let Some(id) = stack.pop() {
            if !kept.insert(id) {
                continue;
            }
            if let Some(checkpoint) = self.checkpoints.get(&id) {
                for parent in &checkpoint.parents {
                    if self.checkpoints.contains_key(parent) {
                        stack.push(*parent);
                    }
                }
            }
        }
        let mut pruned = Pruned::default();
        let existing: Vec<BlobId> = self.checkpoints.keys().copied().collect();
        for id in existing {
            if !kept.contains(&id) {
                self.checkpoints.remove(&id);
                pruned.checkpoints.push(id);
            }
        }
        pruned.checkpoints.sort_by_key(|id| id.0);
        let dropped: HashSet<BlobId> = pruned.checkpoints.iter().copied().collect();

        // 留下来的检查点里，作为别人父结点的不再是 tip；指向已删检查点的父结点是这次
        // 回收主动丢的，不再当缺的父结点去拉。
        let mut referenced: HashSet<BlobId> = HashSet::new();
        let mut missing: HashSet<BlobId> = HashSet::new();
        for checkpoint in self.checkpoints.values() {
            for parent in &checkpoint.parents {
                referenced.insert(*parent);
                if !self.checkpoints.contains_key(parent) && !dropped.contains(parent) {
                    missing.insert(*parent);
                }
            }
        }
        self.missing = missing;
        self.tips = self
            .checkpoints
            .keys()
            .copied()
            .filter(|id| !referenced.contains(id))
            .collect();

        let used: HashSet<BlobId> = self
            .checkpoints
            .values()
            .map(|checkpoint| checkpoint.tree)
            .collect();
        let trees: Vec<BlobId> = self.trees.keys().copied().collect();
        for id in trees {
            if !used.contains(&id) {
                self.trees.remove(&id);
                pruned.trees.push(id);
            }
        }
        pruned.trees.sort_by_key(|id| id.0);
        pruned
    }
}

fn dedupe(mut ids: Vec<BlobId>) -> Vec<BlobId> {
    let mut seen = HashSet::new();
    ids.retain(|id| seen.insert(*id));
    ids
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StateError {
    RegionMismatch,
    EpochMismatch { expected: Epoch, got: Epoch },
    TickGap { expected: u64, got: u64 },
    TimeBackwards { from: u64, to: u64 },
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RegionMismatch => f.write_str("状态增量的区域不对"),
            Self::EpochMismatch { expected, got } => {
                write!(f, "epoch 不符：期望 {expected}，得到 {got}")
            }
            Self::TickGap { expected, got } => {
                write!(f, "tick 接不上：期望从 {expected} 开始，得到 {got}")
            }
            Self::TimeBackwards { from, to } => write!(f, "tick 倒退：{from} → {to}"),
        }
    }
}

impl std::error::Error for StateError {}

/// 订阅者本地保存的区域区块表。这里只记区块快照引用与 Zobrist 摘要，不保存世界内容。
pub struct RegionState {
    region: RegionKey,
    epoch: Epoch,
    tick: u64,
    chunks: HashMap<ChunkPos, TreeEntry>,
}

impl RegionState {
    pub fn from_entries(
        region: RegionKey,
        epoch: Epoch,
        tick: u64,
        entries: &[TreeEntry],
    ) -> Self {
        Self {
            region,
            epoch,
            tick,
            chunks: entries.iter().map(|entry| (entry.chunk, *entry)).collect(),
        }
    }

    pub fn region(&self) -> RegionKey {
        self.region
    }

    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    pub fn tick(&self) -> u64 {
        self.tick
    }

    pub fn chunks(&self) -> impl Iterator<Item = &TreeEntry> {
        self.chunks.values()
    }

    pub fn chunk(&self, chunk: ChunkPos) -> Option<TreeEntry> {
        self.chunks.get(&chunk).copied()
    }

    /// 应用一个区块粒度的增量，返回变化区块指向的 blob。未变的区块留在表里，不重发。
    pub fn apply_delta(&mut self, delta: &StateDelta) -> Result<Vec<BlobId>, StateError> {
        if delta.region != self.region {
            return Err(StateError::RegionMismatch);
        }
        if delta.epoch != self.epoch {
            return Err(StateError::EpochMismatch {
                expected: self.epoch,
                got: delta.epoch,
            });
        }
        if delta.from_tick != self.tick {
            return Err(StateError::TickGap {
                expected: self.tick,
                got: delta.from_tick,
            });
        }
        if delta.to_tick < delta.from_tick {
            return Err(StateError::TimeBackwards {
                from: delta.from_tick,
                to: delta.to_tick,
            });
        }
        let mut blobs = Vec::with_capacity(delta.changes.len());
        for change in &delta.changes {
            self.chunks.insert(change.chunk, *change);
            blobs.push(change.blob);
        }
        self.tick = delta.to_tick;
        Ok(dedupe(blobs))
    }
}

/// 区域所有者侧的区块表：记录脏区块，按次产出区块粒度的增量，并能给当前状态做检查点。
/// 世界 tick 与方块状态由内核适配器喂进来；这里不碰世界内容。
pub struct RegionOwner {
    region: RegionKey,
    epoch: Epoch,
    tick: u64,
    published_tick: u64,
    /// 上一次生成检查点时的 tick。
    checkpoint_tick: u64,
    chunks: HashMap<ChunkPos, TreeEntry>,
    dirty: HashSet<ChunkPos>,
}

impl RegionOwner {
    pub fn new(region: RegionKey, epoch: Epoch, tick: u64) -> Self {
        Self {
            region,
            epoch,
            tick,
            published_tick: tick,
            checkpoint_tick: tick,
            chunks: HashMap::new(),
            dirty: HashSet::new(),
        }
    }

    pub fn from_entries(
        region: RegionKey,
        epoch: Epoch,
        tick: u64,
        entries: &[TreeEntry],
    ) -> Self {
        Self {
            region,
            epoch,
            tick,
            published_tick: tick,
            checkpoint_tick: tick,
            chunks: entries.iter().map(|entry| (entry.chunk, *entry)).collect(),
            dirty: HashSet::new(),
        }
    }

    pub fn chunks(&self) -> impl Iterator<Item = &TreeEntry> {
        self.chunks.values()
    }

    pub fn region(&self) -> RegionKey {
        self.region
    }

    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    pub fn tick(&self) -> u64 {
        self.tick
    }

    pub fn published_tick(&self) -> u64 {
        self.published_tick
    }

    pub fn pending(&self) -> usize {
        self.dirty.len()
    }

    pub fn last_checkpoint_tick(&self) -> u64 {
        self.checkpoint_tick
    }

    /// 距离上次检查点是否已经过了 `interval_ticks` 个 tick。0 按 1 处理。
    pub fn checkpoint_due(&self, interval_ticks: u64) -> bool {
        self.tick.saturating_sub(self.checkpoint_tick) >= interval_ticks.max(1)
    }

    pub fn chunk(&self, chunk: ChunkPos) -> Option<TreeEntry> {
        self.chunks.get(&chunk).copied()
    }

    /// 推进世界 tick。倒退的 tick 不接受。
    pub fn set_tick(&mut self, tick: u64) -> bool {
        if tick < self.tick {
            return false;
        }
        self.tick = tick;
        true
    }

    /// 记一个区块的快照与摘要。内容没变时不算脏，返回 `false`。
    pub fn set_chunk(&mut self, chunk: ChunkPos, blob: BlobId, state: [u8; 32]) -> bool {
        let entry = TreeEntry { chunk, blob, state };
        if self.chunks.get(&chunk) == Some(&entry) {
            return false;
        }
        self.chunks.insert(chunk, entry);
        self.dirty.insert(chunk);
        true
    }

    /// 取下一份增量。有脏区块才返回 `Some`；只有 tick 前进、区块没有变化时返回 `None`。
    /// 下一条增量的 `from_tick` 接上次发布的 `to_tick`，中间空转的 tick 不单独发。
    pub fn next_delta(&mut self) -> Option<StateDelta> {
        if self.dirty.is_empty() {
            return None;
        }
        let mut chunks: Vec<ChunkPos> = self.dirty.drain().collect();
        chunks.sort_by_key(|chunk| (chunk.x, chunk.z));
        let changes = chunks
            .into_iter()
            .filter_map(|chunk| self.chunks.get(&chunk).copied())
            .collect();
        let delta = StateDelta {
            region: self.region,
            epoch: self.epoch,
            from_tick: self.published_tick,
            to_tick: self.tick,
            changes,
        };
        self.published_tick = self.tick;
        Some(delta)
    }

    /// 当前区块表对应的 tree 对象。
    pub fn tree(&self) -> Tree {
        let mut chunks: Vec<TreeEntry> = self.chunks.values().copied().collect();
        chunks.sort_by_key(|entry| (entry.chunk.x, entry.chunk.z));
        Tree {
            region: self.region,
            chunks,
        }
    }

    /// 给当前 tick 生成检查点与 tree，不改检查点周期的起点。tree 的字节由调用方写入内容地址存储。
    pub fn prepare_checkpoint(
        &self,
        parents: Vec<BlobId>,
        state_hash: [u8; 32],
        author: PlayerId,
        author_pubkey: [u8; 32],
        created_ms: u64,
        sig: Signature,
    ) -> Result<(Checkpoint, Tree), ObjectError> {
        let tree = self.tree();
        let tree_id = tree.id()?;
        let checkpoint = Checkpoint {
            region: self.region,
            epoch: self.epoch,
            tick: self.tick,
            parents,
            tree: tree_id,
            state_hash,
            created_ms,
            author,
            author_pubkey,
            sig,
        };
        Ok((checkpoint, tree))
    }

    /// 记下当前 tick 为最近一次检查点的 tick；检查点落盘后调用。
    /// 检查点 tree 已包含当前全部区块，之前标脏的区块不再进增量；下一条增量从这一 tick 接上。
    pub fn commit_checkpoint(&mut self) {
        self.checkpoint_tick = self.tick;
        self.published_tick = self.tick;
        self.dirty.clear();
    }

    /// 给当前 tick 生成检查点与 tree，并记下这次检查点的 tick。tree 的字节由调用方写入内容地址存储。
    pub fn checkpoint(
        &mut self,
        parents: Vec<BlobId>,
        state_hash: [u8; 32],
        author: PlayerId,
        author_pubkey: [u8; 32],
        created_ms: u64,
        sig: Signature,
    ) -> Result<(Checkpoint, Tree), ObjectError> {
        let result =
            self.prepare_checkpoint(parents, state_hash, author, author_pubkey, created_ms, sig)?;
        self.commit_checkpoint();
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use radionoise_wire::checkpoint::{ChunkPos, TreeEntry};
    use radionoise_wire::messages::{PlayerId, Signature};

    fn cp(parents: Vec<BlobId>, tree: BlobId, tick: u64) -> Checkpoint {
        Checkpoint {
            region: RegionKey { x: 1, z: 2 },
            epoch: 3,
            tick,
            parents,
            tree,
            state_hash: [tick as u8; 32],
            created_ms: 1_900_000_000_000 + tick,
            author: PlayerId([7; 16]),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        }
    }

    /// 自定义 epoch 与创建时间的检查点，保留策略测试用。
    fn cp_at(
        epoch: Epoch,
        tick: u64,
        created_ms: u64,
        parents: Vec<BlobId>,
        tree: BlobId,
    ) -> Checkpoint {
        Checkpoint {
            region: RegionKey { x: 1, z: 2 },
            epoch,
            tick,
            parents,
            tree,
            state_hash: [tick as u8; 32],
            created_ms,
            author: PlayerId([7; 16]),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        }
    }

    fn policy(recent: usize, hourly: bool) -> RetentionPolicy {
        RetentionPolicy {
            recent,
            hourly,
            fixed: Vec::new(),
            safe: Vec::new(),
        }
    }

    fn tree(chunk_blobs: &[BlobId]) -> (BlobId, Vec<u8>) {
        let tree = Tree {
            region: RegionKey { x: 1, z: 2 },
            chunks: chunk_blobs
                .iter()
                .enumerate()
                .map(|(i, blob)| TreeEntry {
                    chunk: ChunkPos {
                        x: i as i32,
                        z: 0,
                    },
                    blob: *blob,
                    state: [9; 32],
                })
                .collect(),
        };
        let bytes = tree.to_bytes().unwrap();
        let id = tree.id().unwrap();
        (id, bytes)
    }

    #[test]
    fn tips_need_missing_parents_and_trees() {
        let region = RegionKey { x: 1, z: 2 };
        let tree_id = BlobId([0x44; 32]);
        let parent = cp(Vec::new(), BlobId([0x55; 32]), 100);
        let parent_id = parent.id().unwrap();
        let child = cp(vec![parent_id], tree_id, 140);
        let child_id = child.id().unwrap();
        let fork = cp(vec![parent_id], BlobId([0x66; 32]), 141);
        let fork_id = fork.id().unwrap();

        let mut graph = CheckpointGraph::new();
        let wanted = graph.insert_tips(region, &[child.clone(), fork.clone()]);
        assert_eq!(graph.tips(), {
            let mut ids = vec![child_id, fork_id];
            ids.sort_by_key(|id| id.0);
            ids
        });
        assert_eq!(graph.missing(), vec![parent_id]);
        assert!(wanted.contains(&parent_id));
        assert!(wanted.contains(&tree_id));
        assert!(wanted.contains(&BlobId([0x66; 32])));

        let bytes = parent.to_bytes().unwrap();
        let mut wanted = graph.ingest_blob(parent_id, &bytes, None);
        assert!(graph.missing().is_empty());
        assert_eq!(graph.tips().len(), 2);
        assert!(wanted.contains(&BlobId([0x55; 32])));
        assert_eq!(graph.len(), 3);
        // 已经认识的检查点不再要。
        wanted = graph.insert_tips(region, &[parent]);
        assert!(wanted.is_empty());
    }

    #[test]
    fn tree_blob_names_chunk_blobs() {
        let chunks = [BlobId([0x11; 32]), BlobId([0x22; 32])];
        let (id, bytes) = tree(&chunks);
        let mut graph = CheckpointGraph::new();
        let wanted = graph.ingest_blob(id, &bytes, None);
        assert_eq!(wanted, chunks.to_vec());
        // 内容地址不符的字节不认。
        assert!(graph.ingest_blob(BlobId([0x99; 32]), &bytes, None).is_empty());
        // 普通的区块 blob 不产生后续请求。
        let opaque = b"chunk-bytes";
        let blob = BlobId(sha256(opaque));
        assert!(graph.ingest_blob(blob, opaque, None).is_empty());
    }

    #[test]
    fn tree_blob_is_ordered_by_distance_to_focus() {
        let chunks = [
            BlobId([0x11; 32]),
            BlobId([0x22; 32]),
            BlobId([0x33; 32]),
        ];
        let tree = Tree {
            region: RegionKey { x: 1, z: 2 },
            chunks: vec![
                TreeEntry {
                    chunk: ChunkPos { x: 0, z: 0 },
                    blob: chunks[0],
                    state: [0; 32],
                },
                TreeEntry {
                    chunk: ChunkPos { x: 4, z: 0 },
                    blob: chunks[1],
                    state: [0; 32],
                },
                TreeEntry {
                    chunk: ChunkPos { x: 1, z: 0 },
                    blob: chunks[2],
                    state: [0; 32],
                },
            ],
        };
        let bytes = tree.to_bytes().unwrap();
        let id = tree.id().unwrap();
        let mut graph = CheckpointGraph::new();
        let wanted = graph.ingest_blob(id, &bytes, Some(ChunkPos { x: 0, z: 0 }));
        assert_eq!(wanted, vec![chunks[0], chunks[2], chunks[1]]);
        let mut graph = CheckpointGraph::new();
        let wanted = graph.ingest_blob(id, &bytes, Some(ChunkPos { x: 3, z: 0 }));
        assert_eq!(wanted, vec![chunks[1], chunks[2], chunks[0]]);
    }

    #[test]
    fn region_state_applies_only_contiguous_deltas() {
        let region = RegionKey { x: 1, z: 2 };
        let old = BlobId([0x11; 32]);
        let kept = BlobId([0x22; 32]);
        let new = BlobId([0x33; 32]);
        let entries = [
            TreeEntry {
                chunk: ChunkPos { x: 0, z: 0 },
                blob: old,
                state: [1; 32],
            },
            TreeEntry {
                chunk: ChunkPos { x: 1, z: 0 },
                blob: kept,
                state: [2; 32],
            },
        ];
        let mut state = RegionState::from_entries(region, 3, 40, &entries);
        let change = TreeEntry {
            chunk: ChunkPos { x: 0, z: 0 },
            blob: new,
            state: [3; 32],
        };
        let delta = StateDelta {
            region,
            epoch: 3,
            from_tick: 40,
            to_tick: 41,
            changes: vec![change],
        };
        assert_eq!(state.apply_delta(&delta).unwrap(), vec![new]);
        assert_eq!(state.tick(), 41);
        assert_eq!(state.chunk(ChunkPos { x: 0, z: 0 }).unwrap().blob, new);
        assert_eq!(state.chunk(ChunkPos { x: 1, z: 0 }).unwrap().blob, kept);
        assert_eq!(state.chunks().count(), 2);

        let stale = StateDelta {
            region,
            epoch: 3,
            from_tick: 40,
            to_tick: 42,
            changes: Vec::new(),
        };
        assert_eq!(
            state.apply_delta(&stale),
            Err(StateError::TickGap {
                expected: 41,
                got: 40
            })
        );
        let old_epoch = StateDelta {
            epoch: 2,
            ..stale.clone()
        };
        assert_eq!(
            state.apply_delta(&old_epoch),
            Err(StateError::EpochMismatch {
                expected: 3,
                got: 2
            })
        );
        let other_region = StateDelta {
            region: RegionKey { x: 9, z: 9 },
            ..stale.clone()
        };
        assert_eq!(
            state.apply_delta(&other_region),
            Err(StateError::RegionMismatch)
        );
        let backwards = StateDelta {
            region,
            epoch: 3,
            from_tick: 41,
            to_tick: 40,
            changes: Vec::new(),
        };
        assert_eq!(
            state.apply_delta(&backwards),
            Err(StateError::TimeBackwards { from: 41, to: 40 })
        );
    }

    #[test]
    fn owner_produces_contiguous_deltas() {
        let region = RegionKey { x: 1, z: 2 };
        let old = BlobId([0x11; 32]);
        let kept = BlobId([0x22; 32]);
        let new = BlobId([0x33; 32]);
        let entries = [
            TreeEntry {
                chunk: ChunkPos { x: 0, z: 0 },
                blob: old,
                state: [1; 32],
            },
            TreeEntry {
                chunk: ChunkPos { x: 1, z: 0 },
                blob: kept,
                state: [2; 32],
            },
        ];
        let mut owner = RegionOwner::from_entries(region, 3, 40, &entries);
        assert!(owner.next_delta().is_none());
        assert!(owner.set_chunk(ChunkPos { x: 0, z: 0 }, new, [3; 32]));
        assert!(!owner.set_chunk(ChunkPos { x: 0, z: 0 }, new, [3; 32]));
        assert_eq!(owner.pending(), 1);
        let first = owner.next_delta().unwrap();
        assert_eq!(first.from_tick, 40);
        assert_eq!(first.to_tick, 40);
        assert_eq!(first.changes.len(), 1);
        assert_eq!(first.changes[0].blob, new);
        assert!(owner.next_delta().is_none());

        assert!(owner.set_tick(41));
        assert!(!owner.set_tick(39));
        // 只有 tick 前进、没有区块变化时不发增量；下一次变更从上次发布的 tick 接上。
        assert!(owner.next_delta().is_none());
        assert_eq!(owner.published_tick(), 40);
        let later = BlobId([0x44; 32]);
        assert!(owner.set_chunk(ChunkPos { x: 1, z: 0 }, later, [4; 32]));
        let second = owner.next_delta().unwrap();
        assert_eq!(second.from_tick, 40);
        assert_eq!(second.to_tick, 41);
        assert_eq!(second.changes.len(), 1);
        assert_eq!(second.changes[0].blob, later);
        assert_eq!(owner.published_tick(), 41);

        let mut receiver = RegionState::from_entries(region, 3, 40, &entries);
        assert_eq!(receiver.apply_delta(&first).unwrap(), vec![new]);
        assert_eq!(receiver.tick(), 40);
        assert_eq!(receiver.apply_delta(&second).unwrap(), vec![later]);
        assert_eq!(receiver.tick(), 41);
        assert_eq!(
            receiver.chunk(ChunkPos { x: 0, z: 0 }).unwrap().blob,
            new
        );
        assert_eq!(
            receiver.chunk(ChunkPos { x: 1, z: 0 }).unwrap().blob,
            later
        );
    }

    #[test]
    fn checkpoint_absorbs_dirty_chunks_and_advances_the_published_tick() {
        let region = RegionKey { x: 1, z: 2 };
        let mut owner = RegionOwner::from_entries(region, 3, 40, &[]);
        assert!(owner.set_tick(45));
        assert!(owner.set_chunk(ChunkPos { x: 0, z: 0 }, BlobId([0x11; 32]), [1; 32]));
        assert_eq!(owner.pending(), 1);
        owner
            .checkpoint(
                Vec::new(),
                [7; 32],
                PlayerId([1; 16]),
                [0; 32],
                0,
                Signature([0; 64]),
            )
            .unwrap();
        assert_eq!(owner.pending(), 0);
        assert_eq!(owner.published_tick(), 45);
        assert!(owner.next_delta().is_none());

        // 检查点之后的变更从检查点的 tick 接上，中间空转的 tick 不发增量。
        assert!(owner.set_tick(47));
        assert!(owner.next_delta().is_none());
        assert!(owner.set_chunk(ChunkPos { x: 1, z: 0 }, BlobId([0x22; 32]), [2; 32]));
        let delta = owner.next_delta().unwrap();
        assert_eq!(delta.from_tick, 45);
        assert_eq!(delta.to_tick, 47);
        assert_eq!(delta.changes.len(), 1);
    }

    #[test]
    fn owner_builds_tree_and_checkpoint() {
        let region = RegionKey { x: 1, z: 2 };
        let mut owner = RegionOwner::new(region, 3, 41);
        assert!(owner.set_chunk(ChunkPos { x: 1, z: 0 }, BlobId([0x22; 32]), [2; 32]));
        assert!(owner.set_chunk(ChunkPos { x: 0, z: 0 }, BlobId([0x11; 32]), [1; 32]));
        let tree = owner.tree();
        assert_eq!(tree.chunks.len(), 2);
        assert_eq!(tree.chunks[0].chunk, ChunkPos { x: 0, z: 0 });
        let parent = BlobId([0x99; 32]);
        let (checkpoint, tree_again) = owner
            .checkpoint(
                vec![parent],
                [7; 32],
                PlayerId([5; 16]),
                [0; 32],
                1_900_000_000_000,
                Signature([0; 64]),
            )
            .unwrap();
        assert_eq!(checkpoint.region, region);
        assert_eq!(checkpoint.epoch, 3);
        assert_eq!(checkpoint.tick, 41);
        assert_eq!(checkpoint.parents, vec![parent]);
        assert_eq!(checkpoint.state_hash, [7; 32]);
        assert_eq!(checkpoint.tree, tree.id().unwrap());
        let bytes = tree_again.to_bytes().unwrap();
        assert_eq!(Tree::from_bytes(&bytes).unwrap(), tree_again);
        assert_eq!(BlobId(sha256(&bytes)), checkpoint.tree);
    }

    #[test]
    fn checkpoint_due_follows_the_interval_and_resets_on_checkpoint() {
        let region = RegionKey { x: 1, z: 2 };
        let mut owner = RegionOwner::from_entries(region, 3, 40, &[]);
        assert_eq!(owner.last_checkpoint_tick(), 40);
        assert!(!owner.checkpoint_due(DEFAULT_CHECKPOINT_INTERVAL));

        assert!(owner.set_tick(639));
        assert!(!owner.checkpoint_due(DEFAULT_CHECKPOINT_INTERVAL));
        assert!(owner.set_tick(640));
        assert!(owner.checkpoint_due(DEFAULT_CHECKPOINT_INTERVAL));

        let (checkpoint, tree) = owner
            .checkpoint(
                Vec::new(),
                [7; 32],
                PlayerId([1; 16]),
                [0; 32],
                0,
                Signature([0; 64]),
            )
            .unwrap();
        assert_eq!(checkpoint.tick, 640);
        assert_eq!(checkpoint.tree, tree.id().unwrap());
        assert_eq!(owner.last_checkpoint_tick(), 640);
        assert!(!owner.checkpoint_due(DEFAULT_CHECKPOINT_INTERVAL));
        assert!(!owner.checkpoint_due(DEFAULT_CHECKPOINT_INTERVAL));

        // 调用方可以给更短的间隔。
        assert!(owner.set_tick(700));
        assert!(owner.checkpoint_due(60));
        assert!(!owner.checkpoint_due(61));
        assert!(!owner.checkpoint_due(600));
    }

    #[test]
    fn retention_keeps_the_ancestor_chain_of_the_latest_tip() {
        let region = RegionKey { x: 1, z: 2 };
        let mut graph = CheckpointGraph::new();
        let (tree_id, tree_bytes) = tree(&[BlobId([0x10; 32])]);
        let mut parents = Vec::new();
        let mut ids = Vec::new();
        for tick in [10u64, 20, 30] {
            let checkpoint = cp(parents.clone(), tree_id, tick);
            let id = checkpoint.id().unwrap();
            graph.insert_tips(region, &[checkpoint]);
            graph.ingest_blob(tree_id, &tree_bytes, None);
            parents = vec![id];
            ids.push(id);
        }

        let pruned = graph.retain(&policy(0, false));
        assert!(pruned.checkpoints.is_empty());
        assert_eq!(graph.len(), 3);
        assert_eq!(graph.tips(), vec![ids[2]]);
        assert!(pruned.trees.is_empty());
    }

    #[test]
    fn retention_collects_an_older_epoch_that_the_latest_tip_does_not_reach() {
        let region = RegionKey { x: 1, z: 2 };
        let mut graph = CheckpointGraph::new();
        let (old_tree, old_tree_bytes) = tree(&[BlobId([0x10; 32])]);
        let (new_tree, new_tree_bytes) = tree(&[BlobId([0x20; 32])]);
        let first = cp_at(3, 10, 0, Vec::new(), old_tree);
        let first_id = first.id().unwrap();
        graph.insert_tips(region, &[first]);
        graph.ingest_blob(old_tree, &old_tree_bytes, None);
        let second = cp_at(3, 20, 0, vec![first_id], old_tree);
        let second_id = second.id().unwrap();
        graph.insert_tips(region, &[second]);
        let latest = cp_at(4, 100, 0, Vec::new(), new_tree);
        let latest_id = latest.id().unwrap();
        graph.insert_tips(region, &[latest]);
        graph.ingest_blob(new_tree, &new_tree_bytes, None);

        // 每个区域最新的 tip 是 epoch 4 那个；recent=1 也只留它，epoch 3 的链没人可达。
        let pruned = graph.retain(&policy(1, false));
        let mut dropped = vec![first_id, second_id];
        dropped.sort_by_key(|id| id.0);
        assert_eq!(pruned.checkpoints, dropped);
        assert_eq!(pruned.trees, vec![old_tree]);
        assert_eq!(graph.len(), 1);
        assert_eq!(graph.tips(), vec![latest_id]);
        assert!(graph.tree_entries(old_tree).is_none());
        assert!(graph.tree_entries(new_tree).is_some());
    }

    #[test]
    fn retention_hourly_and_fixed_keep_branches_that_are_not_the_latest_tip() {
        let region = RegionKey { x: 1, z: 2 };
        let mut graph = CheckpointGraph::new();
        let (tree_a, bytes_a) = tree(&[BlobId([0x10; 32])]);
        let (tree_b, bytes_b) = tree(&[BlobId([0x20; 32])]);
        let old = cp_at(3, 10, HOUR_MS * 10, Vec::new(), tree_a);
        let old_id = old.id().unwrap();
        let new = cp_at(3, 20, HOUR_MS * 11, Vec::new(), tree_b);
        let new_id = new.id().unwrap();
        graph.insert_tips(region, &[old, new]);
        graph.ingest_blob(tree_a, &bytes_a, None);
        graph.ingest_blob(tree_b, &bytes_b, None);

        // 每小时留一个，两个分支在不同小时，都留下。
        let pruned = graph.retain(&policy(0, true));
        assert!(pruned.checkpoints.is_empty());
        assert_eq!(graph.len(), 2);

        // 不开小时级时，旧分支只有固定点或安全快照能留住。
        let mut pinned = policy(0, false);
        pinned.fixed = vec![old_id];
        assert!(graph.retain(&pinned).checkpoints.is_empty());
        let mut safe = policy(0, false);
        safe.safe = vec![old_id];
        assert!(graph.retain(&safe).checkpoints.is_empty());

        let pruned = graph.retain(&policy(0, false));
        assert_eq!(pruned.checkpoints, vec![old_id]);
        assert_eq!(pruned.trees, vec![tree_a]);
        assert_eq!(graph.tips(), vec![new_id]);
    }

    #[test]
    fn retention_forgets_missing_parents_of_pruned_checkpoints() {
        let region = RegionKey { x: 1, z: 2 };
        let mut graph = CheckpointGraph::new();
        let (tree_id, tree_bytes) = tree(&[BlobId([0x10; 32])]);
        let missing_parent = BlobId([0xEE; 32]);
        let old = cp_at(3, 10, 0, vec![missing_parent], tree_id);
        let old_id = old.id().unwrap();
        graph.insert_tips(region, &[old]);
        graph.ingest_blob(tree_id, &tree_bytes, None);
        assert_eq!(graph.missing(), vec![missing_parent]);
        let new = cp_at(3, 20, 0, Vec::new(), tree_id);
        let new_id = new.id().unwrap();
        graph.insert_tips(region, &[new]);

        let pruned = graph.retain(&policy(1, false));
        assert_eq!(pruned.checkpoints, vec![old_id]);
        assert!(graph.missing().is_empty());
        assert_eq!(graph.tips(), vec![new_id]);
        // tree 还被新的检查点用着，不删。
        assert!(pruned.trees.is_empty());
        assert!(graph.tree_entries(tree_id).is_some());
    }
}
