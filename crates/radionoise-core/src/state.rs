//! 区域检查点图：已知检查点、tip 与缺的父记录。

use std::collections::{HashMap, HashSet};
use std::fmt;

use radionoise_wire::checkpoint::{Checkpoint, ChunkPos, ObjectError, Tree, TreeEntry};
use radionoise_wire::messages::{BlobId, Epoch, PlayerId, RegionKey, Signature, StateDelta};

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

    /// 还缺的父检查点 id。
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

    /// 取下一份增量。有脏区块或 tick 前进过才返回 `Some`；没有变化时返回 `None`。
    pub fn next_delta(&mut self) -> Option<StateDelta> {
        if self.dirty.is_empty() && self.tick == self.published_tick {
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
            sig,
        };
        Ok((checkpoint, tree))
    }

    /// 记下当前 tick 为最近一次检查点的 tick；检查点落盘后调用。
    pub fn commit_checkpoint(&mut self) {
        self.checkpoint_tick = self.tick;
    }

    /// 给当前 tick 生成检查点与 tree，并记下这次检查点的 tick。tree 的字节由调用方写入内容地址存储。
    pub fn checkpoint(
        &mut self,
        parents: Vec<BlobId>,
        state_hash: [u8; 32],
        author: PlayerId,
        created_ms: u64,
        sig: Signature,
    ) -> Result<(Checkpoint, Tree), ObjectError> {
        let result = self.prepare_checkpoint(parents, state_hash, author, created_ms, sig)?;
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
            sig: Signature([0; 64]),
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
        let second = owner.next_delta().unwrap();
        assert_eq!(second.from_tick, 40);
        assert_eq!(second.to_tick, 41);
        assert!(second.changes.is_empty());
        assert_eq!(owner.published_tick(), 41);

        let mut receiver = RegionState::from_entries(region, 3, 40, &entries);
        assert_eq!(receiver.apply_delta(&first).unwrap(), vec![new]);
        assert_eq!(receiver.tick(), 40);
        assert!(receiver.apply_delta(&second).unwrap().is_empty());
        assert_eq!(receiver.tick(), 41);
        assert_eq!(
            receiver.chunk(ChunkPos { x: 0, z: 0 }).unwrap().blob,
            new
        );
        assert_eq!(
            receiver.chunk(ChunkPos { x: 1, z: 0 }).unwrap().blob,
            kept
        );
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
}
