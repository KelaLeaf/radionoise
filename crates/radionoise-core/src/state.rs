//! 区域检查点图：已知检查点、tip 与缺的父记录。

use std::collections::{HashMap, HashSet};
use std::fmt;

use radionoise_wire::checkpoint::{Checkpoint, ChunkPos, Tree, TreeEntry};
use radionoise_wire::messages::{BlobId, Epoch, RegionKey, StateDelta};

use crate::cache::sha256;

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
}
