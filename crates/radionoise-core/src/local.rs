//! 本地权威区域：区块变更同步写 WAL，重启后从检查点基线加 WAL 复原。

use std::collections::{HashMap, HashSet};

use radionoise_wire::checkpoint::{Checkpoint, ChunkPos, ObjectError, Tree, TreeEntry};
use radionoise_wire::messages::{
    BlobId, Epoch, PlayerId, RegionKey, ResumeDecision, ResumeRange, ResumeVerdict, Signature,
    StateDelta,
};

use crate::host::Host;
use crate::peer::{PeerCore, PeerState};
use crate::state::{DEFAULT_CHECKPOINT_INTERVAL, RegionOwner};
use crate::wal::{HostWal, WalError, WalLog, WalRecord, WalSummary};

/// 默认把 WAL 的追加记录合并刷盘的 tick 数。
pub const DEFAULT_WAL_FLUSH_INTERVAL: u64 = 40;
/// 本机权威默认的 WAL 字节上限：超过后停该区域 tick，等检查点裁剪。
pub const DEFAULT_WAL_LIMIT_BYTES: usize = 64 * 1024 * 1024;
/// 本机权威默认的 WAL 时间上限：从恢复或上次裁剪后的首条记录起算 30 分钟。
pub const DEFAULT_WAL_AGE_MS: u64 = 30 * 60 * 1000;

/// 本机拥有的一块区域。变更先落 WAL 再算进区块表，崩溃后从基线重放。
pub struct LocalOwner {
    region: RegionKey,
    epoch: Epoch,
    owner: RegionOwner,
    /// 检查点 tree 给出的区块表，重放 WAL 时从这里开始。
    baseline: Vec<TreeEntry>,
    base_tick: u64,
    wal: HostWal,
    next_seq: u64,
    /// 本地 WAL 的字节上限；到上限就不接新的本地变更。
    wal_limit: Option<usize>,
    /// 本地 WAL 的时间上限；从恢复或上次裁剪后的首条记录开始算。
    wal_age_limit: Option<u64>,
    /// 当前这段 WAL 的首条记录写入时刻；没有记录时为 `None`。
    wal_since_ms: Option<u64>,
}

impl LocalOwner {
    /// 用检查点 tree 的区块表作基线，重放同 region/epoch 的 WAL 记录。
    /// 基线 tick 比记录新时保留基线 tick。
    pub fn recover(
        host: &mut impl Host,
        region: RegionKey,
        epoch: Epoch,
        tick: u64,
        entries: &[TreeEntry],
    ) -> Self {
        let wal = HostWal::load(host);
        let mut local = Self {
            region,
            epoch,
            owner: RegionOwner::from_entries(region, epoch, tick, entries),
            baseline: entries.to_vec(),
            base_tick: tick,
            wal,
            next_seq: 1,
            wal_limit: None,
            wal_age_limit: None,
            wal_since_ms: None,
        };
        local.rebuild();
        local
    }

    /// 用基线加 WAL 里同 region/epoch 的记录重建区块表。
    fn rebuild(&mut self) {
        let mut owner =
            RegionOwner::from_entries(self.region, self.epoch, self.base_tick, &self.baseline);
        let mut next_seq = 1;
        for record in self.wal.log().records() {
            if record.region != self.region || record.epoch != self.epoch {
                continue;
            }
            let Ok(entry) = postcard::from_bytes::<TreeEntry>(&record.payload) else {
                break;
            };
            owner.set_tick(record.tick);
            // 检查点 tree 已经包含基线 tick 之前的状态；更早的记录只用来续序号与 RESUME，不再重放。
            // 与基线同 tick 的记录仍重放：那个 tick 里检查点之后还可能有变更。
            if self.baseline.is_empty() || record.tick >= self.base_tick {
                owner.set_chunk(entry.chunk, entry.blob, entry.state);
            }
            next_seq = record.seq.saturating_add(1);
        }
        // WAL 要求同一区域的 tick 不倒退；旧 epoch 的记录还在文件里时，新 epoch 从旧 tick 续上。
        if let Some(last) = self.wal.log().latest_tick(self.region) {
            owner.set_tick(last);
        }
        self.owner = owner;
        self.next_seq = next_seq;
    }

    pub fn region(&self) -> RegionKey {
        self.region
    }

    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    pub fn tick(&self) -> u64 {
        self.owner.tick()
    }

    /// 当前区块表对应的 tree 对象。
    pub fn tree(&self) -> Tree {
        self.owner.tree()
    }

    pub fn published_tick(&self) -> u64 {
        self.owner.published_tick()
    }

    pub fn pending(&self) -> usize {
        self.owner.pending()
    }

    pub fn chunk(&self, chunk: ChunkPos) -> Option<TreeEntry> {
        self.owner.chunk(chunk)
    }

    /// 当前区块表里的条目。
    pub fn chunks(&self) -> impl Iterator<Item = &TreeEntry> {
        self.owner.chunks()
    }

    pub fn wal(&self) -> &WalLog {
        self.wal.log()
    }

    pub fn summary(&self) -> Vec<WalSummary> {
        self.wal.log().summary()
    }

    /// 交给权威的 RESUME 摘要：只取本区域本 epoch 的序号区间。
    pub fn resume_ranges(&self) -> Vec<ResumeRange> {
        self.wal
            .log()
            .summary()
            .into_iter()
            .filter(|summary| summary.region == self.region && summary.epoch == self.epoch)
            .map(|summary| ResumeRange {
                region: summary.region,
                epoch: summary.epoch,
                from_seq: summary.from_seq,
                to_seq: summary.to_seq,
            })
            .collect()
    }

    pub fn wal_bytes(&self) -> usize {
        self.wal.byte_len()
    }

    pub fn wal_limit(&self) -> Option<usize> {
        self.wal_limit
    }

    /// 给本地 WAL 设一个字节上限。再写会超过上限时 `set_chunk` 返回 `WalError::Full`，
    /// 这条变更不写盘也不改区块表；调用方据此停这个区域的 tick。
    pub fn with_wal_limit(mut self, max_bytes: usize) -> Self {
        self.wal_limit = Some(max_bytes);
        self
    }

    /// 设置已在手里的本地权威的 WAL 字节上限。
    pub fn set_wal_limit(&mut self, max_bytes: usize) {
        self.wal_limit = Some(max_bytes);
    }

    pub fn wal_age_limit(&self) -> Option<u64> {
        self.wal_age_limit
    }

    pub fn wal_since_ms(&self) -> Option<u64> {
        self.wal_since_ms
    }

    /// 给本地 WAL 设一个时间上限，从恢复或上次裁剪后首条记录的写入时刻开始算。
    /// 到上限后 `set_chunk` 返回 `WalError::Expired`，这一条不写盘也不改区块表；
    /// 调用方落检查点并裁剪 WAL 后重新计时。
    pub fn with_wal_age_limit(mut self, max_age_ms: u64) -> Self {
        self.wal_age_limit = Some(max_age_ms);
        self
    }

    /// 设置已在手里的本地权威的 WAL 时间上限。
    pub fn set_wal_age_limit(&mut self, max_age_ms: u64) {
        self.wal_age_limit = Some(max_age_ms);
    }

    /// 按给定时刻判断 WAL 是否已超过时间上限；还没有记录时返回 `false`。
    pub fn is_wal_expired(&self, now_ms: u64) -> bool {
        match (self.wal_age_limit, self.wal_since_ms) {
            (Some(limit), Some(since)) => now_ms.saturating_sub(since) >= limit,
            _ => false,
        }
    }

    /// 这笔 WAL 已经到或超过上限。
    pub fn is_wal_full(&self) -> bool {
        self.wal_limit
            .is_some_and(|limit| self.wal_bytes() >= limit)
    }

    /// 离上次检查点是否过了 `interval_ticks` 个 tick。
    pub fn checkpoint_due(&self, interval_ticks: u64) -> bool {
        self.owner.checkpoint_due(interval_ticks)
    }

    pub fn last_checkpoint_tick(&self) -> u64 {
        self.owner.last_checkpoint_tick()
    }

    /// 生成检查点与 tree，并记下周期判定的起点。tree 字节由调用方写入内容地址存储。
    pub fn checkpoint(
        &mut self,
        parents: Vec<BlobId>,
        state_hash: [u8; 32],
        author: PlayerId,
        author_pubkey: [u8; 32],
        created_ms: u64,
        sig: Signature,
    ) -> Result<(Checkpoint, Tree), ObjectError> {
        self.owner
            .checkpoint(parents, state_hash, author, author_pubkey, created_ms, sig)
    }

    /// 生成检查点与 tree，交给调用方落盘；`persist` 返回 `true` 才推进检查点周期并裁剪 WAL。
    /// 只裁到权威已确认的 `confirmed_seq`，并留下本区域本 epoch 的最后一条记录当序号锚点，
    /// 重启后由它续号。落盘失败时检查点周期的起点与 WAL 都不动，返回 `Ok(None)`。
    pub fn checkpoint_and_prune(
        &mut self,
        host: &mut impl Host,
        parents: Vec<BlobId>,
        state_hash: [u8; 32],
        author: PlayerId,
        author_pubkey: [u8; 32],
        created_ms: u64,
        sig: Signature,
        confirmed_seq: u64,
        persist: impl FnOnce(&Checkpoint, &Tree) -> bool,
    ) -> Result<Option<(Checkpoint, Tree)>, ObjectError> {
        self.checkpoint_and_store(
            host,
            parents,
            state_hash,
            author,
            author_pubkey,
            created_ms,
            sig,
            confirmed_seq,
            |_, checkpoint, tree| persist(checkpoint, tree),
        )
    }

    /// 与 `checkpoint_and_prune` 相同；`persist` 拿到宿主，把 tree 与检查点写进内容缓存。
    /// 写盘失败的判断在回调里做，回调返回 `false` 时不推进周期也不裁剪 WAL。
    pub fn checkpoint_and_store<H: Host>(
        &mut self,
        host: &mut H,
        parents: Vec<BlobId>,
        state_hash: [u8; 32],
        author: PlayerId,
        author_pubkey: [u8; 32],
        created_ms: u64,
        sig: Signature,
        confirmed_seq: u64,
        persist: impl FnOnce(&mut H, &Checkpoint, &Tree) -> bool,
    ) -> Result<Option<(Checkpoint, Tree)>, ObjectError> {
        let (checkpoint, tree) = self.owner.prepare_checkpoint(
            parents,
            state_hash,
            author,
            author_pubkey,
            created_ms,
            sig,
        )?;
        if !persist(host, &checkpoint, &tree) {
            return Ok(None);
        }
        let through = confirmed_seq.min(self.next_seq.saturating_sub(2));
        self.owner.commit_checkpoint();
        self.prune_through(host, through);
        // 检查点已经覆盖当前全部记录；剩下的锚点不算未落地的 WAL，重新开始计时。
        self.wal_since_ms = None;
        Ok(Some((checkpoint, tree)))
    }

    pub fn set_tick(&mut self, tick: u64) -> bool {
        self.owner.set_tick(tick)
    }

    /// 写入本地区块变更。先落 WAL，成功后才更新区块表；内容没变返回 `false`。
    pub fn set_chunk(
        &mut self,
        host: &mut impl Host,
        chunk: ChunkPos,
        blob: BlobId,
        state: [u8; 32],
    ) -> Result<bool, WalError> {
        let entry = TreeEntry { chunk, blob, state };
        if self.owner.chunk(chunk) == Some(entry) {
            return Ok(false);
        }
        let now_ms = if self.wal_age_limit.is_some() {
            let now = host.now_ms();
            if let Some(since) = self.wal_since_ms {
                let limit = self.wal_age_limit.unwrap_or(0);
                if now.saturating_sub(since) >= limit {
                    return Err(WalError::Expired {
                        since_ms: since,
                        now_ms: now,
                        limit_ms: limit,
                    });
                }
            }
            Some(now)
        } else {
            None
        };
        let record = WalRecord {
            region: self.region,
            epoch: self.epoch,
            tick: self.owner.tick(),
            seq: self.next_seq,
            payload: postcard::to_allocvec(&entry).expect("tree entry encodes"),
        };
        if let Some(limit) = self.wal_limit {
            let used = self.wal.byte_len();
            let need = crate::wal::record_frame_len(&record)?;
            if used.saturating_add(need) > limit {
                return Err(WalError::Full { limit, used, need });
            }
        }
        self.wal.append(host, record)?;
        if let Some(now) = now_ms {
            self.wal_since_ms.get_or_insert(now);
        }
        self.owner.set_chunk(chunk, blob, state);
        self.next_seq = self.next_seq.saturating_add(1);
        Ok(true)
    }

    pub fn next_delta(&mut self) -> Option<StateDelta> {
        self.owner.next_delta()
    }

    /// 检查点对象落地后裁掉本区域本 epoch 已覆盖的记录，文件整体重写。
    pub fn prune_through(&mut self, host: &mut impl Host, through_seq: u64) -> usize {
        let removed = self.wal.prune_through(host, self.region, self.epoch, through_seq);
        self.reset_wal_age_if_empty();
        removed
    }

    /// 本区域本 epoch 的记录裁空后重新开始计 WAL 年龄。
    fn reset_wal_age_if_empty(&mut self) {
        let empty = !self
            .wal
            .log()
            .summary()
            .iter()
            .any(|summary| summary.region == self.region && summary.epoch == self.epoch);
        if empty {
            self.wal_since_ms = None;
        }
    }

    /// 按权威的检查点回滚：丢掉本区域本 epoch 的 WAL，把区块表换成给的基线，返回丢掉的记录数。
    pub fn rollback(&mut self, host: &mut impl Host, tick: u64, entries: &[TreeEntry]) -> usize {
        let records = self.wal.discard_from(host, self.region, self.epoch, 1);
        self.baseline = entries.to_vec();
        self.base_tick = tick;
        self.rebuild();
        self.reset_wal_age_if_empty();
        records
    }

    /// 按权威的 RESUME 裁决处理本地 WAL。
    /// `Partial` 丢弃 `seq >= from_seq` 的记录并从基线重放剩余记录；
    /// `Reject` 丢弃本区域本 epoch 的全部记录，区块表回到基线。
    /// 回滚到权威检查点的数据动作由调用方拿 `VerdictOutcome::Rollback.tick` 完成。
    pub fn apply_verdict(
        &mut self,
        host: &mut impl Host,
        verdict: &ResumeVerdict,
    ) -> VerdictOutcome {
        match verdict.decision {
            ResumeDecision::Accept => VerdictOutcome::Kept,
            ResumeDecision::Partial { from_seq } => {
                let records = self
                    .wal
                    .discard_from(host, self.region, self.epoch, from_seq);
                self.rebuild();
                self.reset_wal_age_if_empty();
                VerdictOutcome::Discarded { records }
            }
            ResumeDecision::Reject { rollback_to_tick } => {
                let records = self.wal.discard_from(host, self.region, self.epoch, 1);
                self.rebuild();
                self.reset_wal_age_if_empty();
                VerdictOutcome::Rollback {
                    tick: rollback_to_tick,
                    records,
                }
            }
        }
    }
}

/// 一次回滚的结果：区域、epoch、回滚到的 tick、丢掉的 WAL 记录数。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RollbackReport {
    pub region: RegionKey,
    pub epoch: Epoch,
    pub tick: u64,
    pub records: usize,
}

/// 回滚后要回填到客户端世界的目标：区域、epoch 与该检查点 tick 的区块快照清单。
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RollbackTarget {
    pub region: RegionKey,
    pub epoch: Epoch,
    pub tick: u64,
    pub entries: Vec<TreeEntry>,
}

/// 一次 `LocalAuthority::drive` 的结果。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DriveReport {
    /// 这次发起了哪个区域的 RESUME。
    pub resumed: Option<RegionKey>,
    /// 这次落到本机的裁决结果。
    pub outcomes: Vec<(RegionKey, VerdictOutcome)>,
    /// 发出的状态增量条数。
    pub published: usize,
    /// 落盘并发出的检查点个数。
    pub checkpoints: usize,
    /// 租约不再匹配、被停掉的区域。
    pub detached: Vec<RegionKey>,
    /// 按权威检查点回滚的结果。
    pub rollback: Option<RollbackReport>,
}

/// 客户端本机权威：按当前租约维护自己的 `LocalOwner`，把 WAL、状态增量、RESUME 与检查点串起来。
/// 接入方在拿到租约时 `attach`，每 tick 调 `advance` 与 `drive`；`drive` 不等待网络，
/// 裁决与权威确认在后续调用里生效。
pub struct LocalAuthority {
    regions: HashMap<RegionKey, LocalOwner>,
    game_tick: u64,
    checkpoint_interval: u64,
    /// 正在等 RESUME 裁决的区域。
    resuming: Option<RegionKey>,
    /// 已经与权威对过账的区域；连上之前清空，连上后按 WAL 是否为空重新标记。
    reconciled: HashSet<RegionKey>,
    /// WAL 写不下或因超时拒写的区域，停 tick 直到检查点把它裁掉。
    blocked: HashSet<RegionKey>,
    /// 以空基线接管的区域，整区喂完并落过初始检查点之前不落周期检查点。
    awaiting_initial: HashSet<RegionKey>,
    /// 上一次 `drive` 时对端是否 Ready。
    linked: bool,
    /// 还有追加到 WAL 但没刷盘的记录。
    wal_dirty: bool,
    /// 本轮第一条未刷盘记录的写入 tick；没有未刷盘记录时不看它。
    wal_flush_tick: u64,
    /// 距第一条未刷盘记录多少 tick 后刷盘。
    wal_flush_interval: u64,
    /// 新接管区域用的 WAL 字节上限；`None` 表示不按字节限制。
    wal_limit: Option<usize>,
    /// 新接管区域用的 WAL 时间上限；`None` 表示不按时间限制。
    wal_age_limit: Option<u64>,
}

impl LocalAuthority {
    pub fn new() -> Self {
        Self {
            regions: HashMap::new(),
            game_tick: 0,
            checkpoint_interval: DEFAULT_CHECKPOINT_INTERVAL,
            resuming: None,
            reconciled: HashSet::new(),
            blocked: HashSet::new(),
            awaiting_initial: HashSet::new(),
            linked: false,
            wal_dirty: false,
            wal_flush_tick: 0,
            wal_flush_interval: DEFAULT_WAL_FLUSH_INTERVAL,
            wal_limit: Some(DEFAULT_WAL_LIMIT_BYTES),
            wal_age_limit: Some(DEFAULT_WAL_AGE_MS),
        }
    }

    pub fn with_checkpoint_interval(mut self, interval_ticks: u64) -> Self {
        self.checkpoint_interval = interval_ticks;
        self
    }

    /// WAL 合并刷盘的间隔；0 按 1 处理。
    pub fn with_wal_flush_interval(mut self, interval_ticks: u64) -> Self {
        self.wal_flush_interval = interval_ticks.max(1);
        self
    }

    /// 之后接管的区域用这个 WAL 字节上限；不调用时用 [`DEFAULT_WAL_LIMIT_BYTES`]。
    pub fn with_wal_limit(mut self, max_bytes: usize) -> Self {
        self.wal_limit = Some(max_bytes);
        self
    }

    /// 之后接管的区域用这个 WAL 时间上限；不调用时用 [`DEFAULT_WAL_AGE_MS`]。
    pub fn with_wal_age_limit(mut self, max_age_ms: u64) -> Self {
        self.wal_age_limit = Some(max_age_ms);
        self
    }

    pub fn checkpoint_interval(&self) -> u64 {
        self.checkpoint_interval
    }

    /// 这个区域当前能不能 tick：持有且 WAL 没有因上限拒写。
    pub fn can_tick(&self, region: RegionKey) -> bool {
        self.regions.contains_key(&region) && !self.blocked.contains(&region)
    }

    /// 区域因 WAL 上限停着 tick。
    pub fn is_blocked(&self, region: RegionKey) -> bool {
        self.blocked.contains(&region)
    }

    /// 给已在手里的区域设 WAL 字节上限；区域没有本地权威时返回 `false`。
    pub fn set_wal_limit(&mut self, region: RegionKey, max_bytes: usize) -> bool {
        match self.regions.get_mut(&region) {
            Some(owner) => {
                owner.set_wal_limit(max_bytes);
                true
            }
            None => false,
        }
    }

    /// 给已在手里的区域设 WAL 时间上限；区域没有本地权威时返回 `false`。
    pub fn set_wal_age_limit(&mut self, region: RegionKey, max_age_ms: u64) -> bool {
        match self.regions.get_mut(&region) {
            Some(owner) => {
                owner.set_wal_age_limit(max_age_ms);
                true
            }
            None => false,
        }
    }

    pub fn len(&self) -> usize {
        self.regions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.regions.is_empty()
    }

    pub fn owner(&self, region: RegionKey) -> Option<&LocalOwner> {
        self.regions.get(&region)
    }

    /// 本机权威当前区域表引用的区块快照。离线续玩与下一次检查点都要用这些 blob。
    pub fn referenced_content(&self) -> Vec<BlobId> {
        let mut blobs: Vec<BlobId> = self
            .regions
            .values()
            .flat_map(|local| local.chunks())
            .map(|entry| entry.blob)
            .collect();
        blobs.sort_by_key(|blob| blob.0);
        blobs.dedup();
        blobs
    }

    /// 区域按坐标排好序，发消息与落检查点的顺序不随哈希表变化。
    fn sorted_regions(&self) -> Vec<RegionKey> {
        let mut regions: Vec<RegionKey> = self.regions.keys().copied().collect();
        regions.sort_by_key(|region| (region.x, region.z));
        regions
    }

    pub fn game_tick(&self) -> u64 {
        self.game_tick
    }

    /// 正在等 RESUME 裁决的区域。
    pub fn resuming(&self) -> Option<RegionKey> {
        self.resuming
    }

    /// 接管一个区域：用检查点 tree 作基线恢复同 epoch 的 WAL。区域已有同 epoch 的本地权威时
    /// 保留原来的表。返回值表示这次是否建立了新表。
    pub fn attach(
        &mut self,
        host: &mut impl Host,
        region: RegionKey,
        epoch: Epoch,
        tick: u64,
        entries: &[TreeEntry],
    ) -> bool {
        if let Some(existing) = self.regions.get(&region)
            && existing.epoch() == epoch
        {
            return false;
        }
        if self.resuming == Some(region) {
            self.resuming = None;
        }
        let mut owner = LocalOwner::recover(host, region, epoch, tick, entries);
        if let Some(limit) = self.wal_limit {
            owner = owner.with_wal_limit(limit);
        }
        if let Some(age) = self.wal_age_limit {
            owner = owner.with_wal_age_limit(age);
        }
        if owner.resume_ranges().is_empty() {
            self.reconciled.insert(region);
        } else {
            self.reconciled.remove(&region);
        }
        if entries.is_empty() {
            self.awaiting_initial.insert(region);
        } else {
            self.awaiting_initial.remove(&region);
        }
        // 从 WAL 恢复出的记录可能带更高的 tick，本地时钟不能停在更早的位置。
        self.game_tick = self.game_tick.max(owner.tick());
        self.regions.insert(region, owner);
        self.blocked.remove(&region);
        true
    }

    /// 推进本地游戏 tick，所有持有的区域跟着走；因 WAL 上限停着的区域不前进。
    pub fn advance(&mut self, tick: u64) {
        self.game_tick = tick;
        for (region, owner) in self.regions.iter_mut() {
            if self.blocked.contains(region) {
                continue;
            }
            owner.set_tick(tick);
        }
    }

    /// 写入本地区块变更，先落 WAL。区域没有本地权威时返回 `Ok(false)`。
    /// WAL 写不下或已超时返回对应的 `WalError`，同时把这个区域标为停 tick，等检查点裁剪后恢复。
    pub fn set_chunk(
        &mut self,
        host: &mut impl Host,
        region: RegionKey,
        chunk: ChunkPos,
        blob: BlobId,
        state: [u8; 32],
    ) -> Result<bool, WalError> {
        let Some(owner) = self.regions.get_mut(&region) else {
            return Ok(false);
        };
        let result = owner.set_chunk(host, chunk, blob, state);
        if matches!(
            result,
            Err(WalError::Full { .. } | WalError::Expired { .. })
        ) {
            self.blocked.insert(region);
        } else if matches!(result, Ok(true)) {
            if !self.wal_dirty {
                self.wal_flush_tick = self.game_tick;
            }
            self.wal_dirty = true;
        }
        result
    }

    /// 该区域检查点到期，且 WAL 里还有权威没确认的记录。在线期间的状态增量不带确认，
    /// 发一条 RESUME 让权威把它已收下的序号回过来。
    fn confirmation_due(&self, region: RegionKey, owner: &LocalOwner, peer: &PeerCore) -> bool {
        let due = self.blocked.contains(&region)
            || (owner.checkpoint_due(self.checkpoint_interval)
                && !self.awaiting_initial.contains(&region));
        if !due {
            return false;
        }
        let Some(last) = owner.resume_ranges().iter().map(|range| range.to_seq).max() else {
            return false;
        };
        last > peer.acked_seq(region, owner.epoch())
    }

    /// 立刻给某个持有区域落一个检查点并把 tip 发给权威，不看周期。区域没有对账、正在等裁决
    /// 或没有有效票据时返回 `false`。
    pub fn checkpoint_now(
        &mut self,
        host: &mut impl Host,
        peer: &mut PeerCore,
        region: RegionKey,
    ) -> bool {
        let saved = self.checkpoint_region(host, peer, region);
        if saved {
            self.awaiting_initial.remove(&region);
        }
        saved
    }

    /// 给一个已经对账的区域落检查点并把 tip 发给权威。成功落盘且发出 tip 时返回 `true`。
    fn checkpoint_region(
        &mut self,
        host: &mut impl Host,
        peer: &mut PeerCore,
        region: RegionKey,
    ) -> bool {
        if !self.reconciled.contains(&region) || self.resuming == Some(region) {
            return false;
        }
        let Some(author) = peer.ticket().map(|ticket| ticket.uuid) else {
            return false;
        };
        let Some(owner) = self.regions.get_mut(&region) else {
            return false;
        };
        let epoch = owner.epoch();
        let parents: Vec<BlobId> = peer
            .checkpoints()
            .tips()
            .into_iter()
            .filter(|id| {
                peer.checkpoints()
                    .checkpoint(*id)
                    .map(|checkpoint| checkpoint.region)
                    == Some(region)
            })
            .collect();
        let confirmed = peer.acked_seq(region, epoch);
        let state_hash = host.state_hash(region).unwrap_or([0; 32]);
        let created_ms = host.now_ms();
        // 先用零签名搭出检查点字段，长期身份签的是除 sig 外的全部字段；填写签名后
        // 检查点 id（含 sig 的编码哈希）才最终确定。
        let Ok(tree_id) = owner.tree().id() else {
            return false;
        };
        let author_pubkey = peer.longterm_pubkey().unwrap_or([0; 32]);
        let unsigned = Checkpoint {
            region,
            epoch,
            tick: owner.tick(),
            parents: parents.clone(),
            tree: tree_id,
            state_hash,
            created_ms,
            author,
            author_pubkey,
            sig: Signature([0; 64]),
        };
        let sig = peer.sign_checkpoint(&unsigned);
        let saved = owner.checkpoint_and_store(
            host,
            parents,
            state_hash,
            author,
            author_pubkey,
            created_ms,
            sig,
            confirmed,
            |host, checkpoint, tree| {
                let (Ok(tree_bytes), Ok(checkpoint_bytes)) =
                    (tree.to_bytes(), checkpoint.to_bytes())
                else {
                    return false;
                };
                host.cache_store(BlobId(crate::cache::sha256(&tree_bytes)), &tree_bytes);
                host.cache_store(
                    BlobId(crate::cache::sha256(&checkpoint_bytes)),
                    &checkpoint_bytes,
                );
                true
            },
        );
        if let Ok(Some((checkpoint, tree))) = saved {
            // 检查点落盘并裁剪过，WAL 有空间了；还没刷盘的追加记录在这里刷掉。
            self.blocked.remove(&region);
            if self.wal_dirty {
                host.wal_flush();
                self.wal_dirty = false;
                self.wal_flush_tick = self.game_tick;
            }
            peer.note_local_checkpoint(host, &checkpoint, &tree);
            return peer.send_checkpoint_tips(host, region, vec![checkpoint]);
        }
        false
    }

    /// 与对端同步一次：先按租约停掉不再持有的区域，应用已经回来的裁决，发出待发的状态
    /// 增量；没有待裁决的区域时，先给未对账的区域发 RESUME，再对检查点到期的区域发一条
    /// 确认用的 RESUME；最后按权威确认的序号落检查点并把 tip 发给权威。
    pub fn drive(&mut self, host: &mut impl Host, peer: &mut PeerCore) -> DriveReport {
        let mut report = DriveReport::default();
        let ready = peer.state() == PeerState::Ready;
        if ready && !self.linked {
            // 重新连上：之前的对账不再算数，有 WAL 的区域要再对一次。
            self.reconciled.clear();
            for (region, owner) in &self.regions {
                if owner.resume_ranges().is_empty() {
                    self.reconciled.insert(*region);
                }
            }
        }
        self.linked = ready;
        if !ready {
            self.resuming = None;
            return report;
        }

        let leases: Vec<(RegionKey, Epoch)> = peer
            .grant()
            .map(|grant| {
                grant
                    .leases
                    .iter()
                    .map(|lease| (lease.region, lease.epoch))
                    .collect()
            })
            .unwrap_or_default();
        let held_regions = self.sorted_regions();
        for region in held_regions {
            let held = leases.iter().any(|(leased, epoch)| {
                *leased == region && *epoch == self.regions[&region].epoch()
            });
            if held {
                continue;
            }
            self.regions.remove(&region);
            self.reconciled.remove(&region);
            self.blocked.remove(&region);
            self.awaiting_initial.remove(&region);
            if self.resuming == Some(region) {
                self.resuming = None;
            }
            report.detached.push(region);
        }

        if let Some(rollback) = peer.rollback().copied()
            && let Some(owner) = self.regions.get(&rollback.region)
        {
            if owner.epoch() != rollback.epoch {
                // 回滚针对的是旧 epoch，丢掉这条要求。
                peer.take_rollback();
            } else {
                let entries = peer
                    .checkpoints()
                    .state_at(rollback.region, rollback.epoch, rollback.tick)
                    .map(<[TreeEntry]>::to_vec);
                if let Some(entries) = entries {
                    if let Some(owner) = self.regions.get_mut(&rollback.region) {
                        let records = owner.rollback(host, rollback.tick, &entries);
                        report.rollback = Some(RollbackReport {
                            region: rollback.region,
                            epoch: rollback.epoch,
                            tick: rollback.tick,
                            records,
                        });
                    }
                    self.blocked.remove(&rollback.region);
                    self.awaiting_initial.remove(&rollback.region);
                    self.reconciled.insert(rollback.region);
                    if self.resuming == Some(rollback.region) {
                        self.resuming = None;
                    }
                    peer.take_rollback();
                }
            }
        }

        if let Some(region) = self.resuming
            && let Some(verdict) = peer.resume_verdict()
        {
            if let Some(owner) = self.regions.get_mut(&region) {
                let outcome = owner.apply_verdict(host, &verdict);
                report.outcomes.push((region, outcome));
            }
            self.reconciled.insert(region);
            self.resuming = None;
        }

        let regions = self.sorted_regions();
        for region in &regions {
            if !self.reconciled.contains(region) {
                continue;
            }
            let Some(owner) = self.regions.get_mut(region) else {
                continue;
            };
            while let Some(delta) = owner.next_delta() {
                if !peer.send_state_delta(host, delta) {
                    break;
                }
                report.published += 1;
            }
        }

        if self.resuming.is_none() {
            let mut chosen = None;
            for region in &regions {
                if self.reconciled.contains(region) {
                    continue;
                }
                let Some(owner) = self.regions.get(region) else {
                    continue;
                };
                if !owner.resume_ranges().is_empty() {
                    chosen = Some(*region);
                    break;
                }
            }
            if chosen.is_none() {
                for region in &regions {
                    if !self.reconciled.contains(region) {
                        continue;
                    }
                    let Some(owner) = self.regions.get(region) else {
                        continue;
                    };
                    if self.confirmation_due(*region, owner, peer) {
                        chosen = Some(*region);
                        break;
                    }
                }
            }
            if let Some(region) = chosen
                && let Some(owner) = self.regions.get(&region)
                && peer.resume(host, owner.epoch(), owner.resume_ranges())
            {
                self.resuming = Some(region);
                report.resumed = Some(region);
            }
        }

        for region in &regions {
            if !self.reconciled.contains(region) || self.resuming == Some(*region) {
                continue;
            }
            let due = {
                let Some(owner) = self.regions.get(region) else {
                    continue;
                };
                self.blocked.contains(region)
                    || (owner.checkpoint_due(self.checkpoint_interval)
                        && !self.awaiting_initial.contains(region))
            };
            if due && self.checkpoint_region(host, peer, *region) {
                report.checkpoints += 1;
            }
        }
        // 周期检查点可能已经重写过 WAL；剩下的追加记录按 tick 合并刷盘。
        if self.wal_dirty
            && (self.game_tick < self.wal_flush_tick
                || self.game_tick.saturating_sub(self.wal_flush_tick) >= self.wal_flush_interval)
        {
            host.wal_flush();
            self.wal_dirty = false;
            self.wal_flush_tick = self.game_tick;
        }
        report
    }
}

impl Default for LocalAuthority {
    fn default() -> Self {
        Self::new()
    }
}

/// 裁决落到本地 WAL 后的结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerdictOutcome {
    /// 权威接受，本地记录保留。
    Kept,
    /// 丢弃了 `seq >= from_seq` 的记录，区块表按剩余记录重建。
    Discarded { records: usize },
    /// 丢弃了本区域本 epoch 的全部本地记录；调用方按 `tick` 回滚到权威检查点。
    Rollback { tick: u64, records: usize },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockHost;

    fn region() -> RegionKey {
        RegionKey { x: 1, z: 2 }
    }

    fn entry(x: i32, blob: u8, state: u8) -> TreeEntry {
        TreeEntry {
            chunk: ChunkPos { x, z: 0 },
            blob: BlobId([blob; 32]),
            state: [state; 32],
        }
    }

    #[test]
    fn recovery_continues_the_tick_of_the_previous_epoch_in_the_wal() {
        let mut host = MockHost::default();
        let mut wal = HostWal::load(&mut host);
        wal.append(
            &mut host,
            WalRecord {
                region: region(),
                epoch: 1,
                tick: 100,
                seq: 1,
                payload: postcard::to_allocvec(&entry(0, 1, 1)).unwrap(),
            },
        )
        .unwrap();

        // 旧 epoch 的 tick 到 100，新 epoch 带空基线从 tick 0 接管。
        let mut owner = LocalOwner::recover(&mut host, region(), 2, 0, &[]);
        assert_eq!(owner.tick(), 100);
        owner
            .set_chunk(
                &mut host,
                ChunkPos { x: 0, z: 0 },
                BlobId([0x33; 32]),
                [3; 32],
            )
            .unwrap();
        let ranges = owner.resume_ranges();
        assert_eq!(ranges.len(), 1);
        assert_eq!(ranges[0].epoch, 2);
    }

    #[test]
    fn local_owner_recovers_pending_changes_after_restart() {
        let base = [entry(0, 0x11, 1), entry(1, 0x22, 2)];
        let mut host = MockHost::default();
        let mut owner = LocalOwner::recover(&mut host, region(), 3, 40, &base);
        assert_eq!(owner.pending(), 0);
        assert_eq!(owner.summary(), Vec::new());

        assert!(owner.set_tick(41));
        assert!(owner.set_chunk(&mut host, ChunkPos { x: 0, z: 0 }, BlobId([0x33; 32]), [3; 32]).unwrap());
        assert!(!owner.set_chunk(&mut host, ChunkPos { x: 0, z: 0 }, BlobId([0x33; 32]), [3; 32]).unwrap());
        assert_eq!(owner.pending(), 1);
        assert_eq!(owner.wal().len(), 1);
        assert_eq!(owner.tick(), 41);
        let deltas: Vec<StateDelta> = owner.next_delta().into_iter().collect();
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].from_tick, 40);
        assert_eq!(deltas[0].to_tick, 41);

        // 进程重启：用同一个基线和 WAL 重建。
        let mut recovered = LocalOwner::recover(&mut host, region(), 3, 40, &base);
        assert_eq!(recovered.tick(), 41);
        assert_eq!(recovered.pending(), 1);
        assert_eq!(recovered.chunk(ChunkPos { x: 0, z: 0 }), Some(entry(0, 0x33, 3)));
        assert_eq!(recovered.chunk(ChunkPos { x: 1, z: 0 }), Some(entry(1, 0x22, 2)));
        let delta = recovered.next_delta().unwrap();
        assert_eq!(delta.from_tick, 40);
        assert_eq!(delta.to_tick, 41);
        assert_eq!(delta.changes, vec![entry(0, 0x33, 3)]);
        // 重启后新变更接着原有序号写。
        assert!(recovered.set_chunk(&mut host, ChunkPos { x: 1, z: 0 }, BlobId([0x44; 32]), [4; 32]).unwrap());
        assert_eq!(recovered.wal().len(), 2);
    }

    #[test]
    fn referenced_content_covers_current_local_chunks() {
        let mut host = MockHost::default();
        let mut local = LocalAuthority::new();
        assert!(local.attach(&mut host, region(), 3, 5, &[entry(0, 0x11, 1)]));
        local.advance(6);
        assert!(local
            .set_chunk(&mut host, region(), ChunkPos { x: 1, z: 0 }, BlobId([0x22; 32]), [2; 32])
            .unwrap());
        let refs = local.referenced_content();
        assert!(refs.contains(&BlobId([0x11; 32])));
        assert!(refs.contains(&BlobId([0x22; 32])));
        assert_eq!(refs.len(), 2);
    }

    #[test]
    fn attach_resumes_the_tick_from_written_records() {
        let mut host = MockHost::default();
        let mut owner = LocalOwner::recover(&mut host, region(), 3, 40, &[]);
        owner.set_tick(50);
        assert!(owner
            .set_chunk(&mut host, ChunkPos { x: 0, z: 0 }, BlobId([0x33; 32]), [3; 32])
            .unwrap());

        // 新会话 attach 传进来的 tick 很小；本地权威按 WAL 记录的 tick 续上。
        let mut local = LocalAuthority::new();
        assert!(local.attach(&mut host, region(), 3, 5, &[]));
        assert_eq!(local.owner(region()).unwrap().tick(), 50);
        assert_eq!(local.game_tick(), 50);
        local.advance(51);
        assert_eq!(local.owner(region()).unwrap().tick(), 51);
    }

    #[test]
    fn recovery_discards_a_torn_tail_and_keeps_earlier_records() {
        let base = [entry(0, 0x11, 1)];
        let mut host = MockHost::default();
        let mut owner = LocalOwner::recover(&mut host, region(), 3, 40, &base);
        owner
            .set_chunk(&mut host, ChunkPos { x: 0, z: 0 }, BlobId([0x33; 32]), [3; 32])
            .unwrap();
        let good = host.wal().to_vec();
        let mut torn = good.clone();
        torn.extend_from_slice(&[8, 0, 0, 0, 1, 2, 3]);
        host.set_wal(torn);

        let recovered = LocalOwner::recover(&mut host, region(), 3, 40, &base);
        assert_eq!(host.wal(), good.as_slice());
        assert_eq!(recovered.pending(), 1);
        assert_eq!(recovered.wal().len(), 1);
    }

    #[test]
    fn recovery_skips_other_regions_and_epochs() {
        use crate::host::Host as _;
        let base = [entry(0, 0x11, 1)];
        let mut host = MockHost::default();
        // 另一个区域另一 epoch 的记录，以及同区域旧 epoch 的记录。
        let mut foreign = WalLog::new();
        foreign
            .append(WalRecord {
                region: RegionKey { x: 9, z: 9 },
                epoch: 3,
                tick: 40,
                seq: 1,
                payload: postcard::to_allocvec(&entry(0, 0xaa, 9)).unwrap(),
            })
            .unwrap();
        foreign
            .append(WalRecord {
                region: region(),
                epoch: 2,
                tick: 40,
                seq: 1,
                payload: postcard::to_allocvec(&entry(0, 0xbb, 8)).unwrap(),
            })
            .unwrap();
        host.wal_append(&foreign.to_bytes().unwrap());

        let recovered = LocalOwner::recover(&mut host, region(), 3, 40, &base);
        assert_eq!(recovered.pending(), 0);
        assert_eq!(recovered.chunk(ChunkPos { x: 0, z: 0 }), Some(entry(0, 0x11, 1)));
        let mut recovered = recovered;
        recovered
            .set_chunk(&mut host, ChunkPos { x: 0, z: 0 }, BlobId([0xcc; 32]), [7; 32])
            .unwrap();
        let records = recovered.wal().records();
        let last = records.last().unwrap();
        assert_eq!(last.region, region());
        assert_eq!(last.epoch, 3);
        assert_eq!(last.seq, 1);
    }

    #[test]
    fn recovery_keeps_the_checkpoint_baseline_over_older_wal_records() {
        let base = [entry(0, 0x11, 1)];
        let mut host = MockHost::default();
        let mut wal = WalLog::new();
        wal.append(WalRecord {
            region: region(),
            epoch: 3,
            tick: 39,
            seq: 1,
            payload: postcard::to_allocvec(&entry(0, 0xaa, 9)).unwrap(),
        })
        .unwrap();
        wal.append(WalRecord {
            region: region(),
            epoch: 3,
            tick: 41,
            seq: 2,
            payload: postcard::to_allocvec(&entry(1, 0x22, 2)).unwrap(),
        })
        .unwrap();
        host.wal_append(&wal.to_bytes().unwrap());

        let mut recovered = LocalOwner::recover(&mut host, region(), 3, 40, &base);
        // 基线在 tick 40：tick 39 的 WAL 记录不覆盖基线，tick 41 的记录照常重放。
        assert_eq!(recovered.chunk(ChunkPos { x: 0, z: 0 }), Some(entry(0, 0x11, 1)));
        assert_eq!(recovered.chunk(ChunkPos { x: 1, z: 0 }), Some(entry(1, 0x22, 2)));
        assert_eq!(recovered.tick(), 41);
        assert_eq!(recovered.pending(), 1);
        let summaries = recovered.summary();
        assert_eq!((summaries[0].from_seq, summaries[0].to_seq), (1, 2));
        recovered
            .set_chunk(&mut host, ChunkPos { x: 2, z: 0 }, BlobId([0x33; 32]), [3; 32])
            .unwrap();
        assert_eq!(recovered.wal().records().last().unwrap().seq, 3);
    }

    #[test]
    fn prune_rewrites_the_wal_file() {
        let base = [entry(0, 0x11, 1)];
        let mut host = MockHost::default();
        let mut owner = LocalOwner::recover(&mut host, region(), 3, 40, &base);
        owner
            .set_chunk(&mut host, ChunkPos { x: 0, z: 0 }, BlobId([0x33; 32]), [3; 32])
            .unwrap();
        owner
            .set_chunk(&mut host, ChunkPos { x: 1, z: 0 }, BlobId([0x44; 32]), [4; 32])
            .unwrap();
        assert_eq!(owner.prune_through(&mut host, 1), 1);
        assert_eq!(owner.wal().len(), 1);
        let (loaded, used) = WalLog::from_bytes(host.wal());
        assert_eq!(used, host.wal().len());
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.records()[0].seq, 2);
        // 序号继续从 2 之后接。
        owner
            .set_chunk(&mut host, ChunkPos { x: 0, z: 0 }, BlobId([0x55; 32]), [5; 32])
            .unwrap();
        assert_eq!(owner.summary()[0].from_seq, 2);
        assert_eq!(owner.summary()[0].to_seq, 3);
    }

    fn chunk(x: i32) -> ChunkPos {
        ChunkPos { x, z: 0 }
    }

    #[test]
    fn partial_verdict_discards_tail_and_rebuilds_from_baseline() {
        let base = [entry(0, 0x11, 1)];
        let mut host = MockHost::default();
        let mut owner = LocalOwner::recover(&mut host, region(), 3, 40, &base);
        owner
            .set_chunk(&mut host, chunk(0), BlobId([0x33; 32]), [3; 32])
            .unwrap();
        owner
            .set_chunk(&mut host, chunk(1), BlobId([0x44; 32]), [4; 32])
            .unwrap();
        assert_eq!(owner.wal().len(), 2);

        let accept = ResumeVerdict {
            decision: ResumeDecision::Accept,
        };
        assert_eq!(owner.apply_verdict(&mut host, &accept), VerdictOutcome::Kept);
        assert_eq!(owner.wal().len(), 2);

        let partial = ResumeVerdict {
            decision: ResumeDecision::Partial { from_seq: 2 },
        };
        assert_eq!(
            owner.apply_verdict(&mut host, &partial),
            VerdictOutcome::Discarded { records: 1 }
        );
        assert_eq!(owner.wal().len(), 1);
        assert_eq!(owner.pending(), 1);
        assert_eq!(
            owner.chunk(chunk(0)).unwrap().blob,
            BlobId([0x33; 32]),
            "保留的记录仍然生效"
        );
        assert_eq!(owner.chunk(chunk(1)), None, "被丢弃的记录不再出现在区块表");
        let (loaded, used) = WalLog::from_bytes(host.wal());
        assert_eq!(used, host.wal().len());
        assert_eq!(loaded.len(), 1);

        // 丢弃后新的本地变更接着缺少的序号写。
        owner
            .set_chunk(&mut host, chunk(1), BlobId([0x55; 32]), [5; 32])
            .unwrap();
        assert_eq!(owner.wal().len(), 2);
        assert_eq!(owner.wal().records().last().unwrap().seq, 2);
    }

    #[test]
    fn reject_verdict_clears_local_records_and_reports_rollback_tick() {
        let base = [entry(0, 0x11, 1)];
        let mut host = MockHost::default();
        let mut owner = LocalOwner::recover(&mut host, region(), 3, 40, &base);
        owner
            .set_chunk(&mut host, chunk(0), BlobId([0x33; 32]), [3; 32])
            .unwrap();
        owner
            .set_chunk(&mut host, chunk(1), BlobId([0x44; 32]), [4; 32])
            .unwrap();

        let reject = ResumeVerdict {
            decision: ResumeDecision::Reject {
                rollback_to_tick: 120,
            },
        };
        assert_eq!(
            owner.apply_verdict(&mut host, &reject),
            VerdictOutcome::Rollback {
                tick: 120,
                records: 2
            }
        );
        assert_eq!(owner.wal().len(), 0);
        assert_eq!(owner.pending(), 0);
        assert_eq!(owner.chunk(chunk(0)), Some(entry(0, 0x11, 1)));
        assert_eq!(owner.chunk(chunk(1)), None);
        assert!(host.wal().is_empty());
    }

    #[test]
    fn wal_limit_rejects_the_change_without_touching_state() {
        let base = [entry(0, 0x11, 1)];
        let mut host = MockHost::default();
        let mut owner = LocalOwner::recover(&mut host, region(), 3, 40, &base);
        owner
            .set_chunk(&mut host, chunk(0), BlobId([0x33; 32]), [3; 32])
            .unwrap();
        let used = owner.wal_bytes();
        owner = owner.with_wal_limit(used + 5);
        assert_eq!(owner.wal_limit(), Some(used + 5));

        let error = owner
            .set_chunk(&mut host, chunk(1), BlobId([0x44; 32]), [4; 32])
            .unwrap_err();
        assert!(matches!(error, WalError::Full { .. }));
        assert_eq!(owner.wal_bytes(), used);
        assert_eq!(owner.wal().len(), 1);
        assert_eq!(owner.chunk(chunk(1)), None);
        assert_eq!(owner.pending(), 1);

        // 放宽上限后能写进去。
        owner = owner.with_wal_limit(used + 200);
        owner
            .set_chunk(&mut host, chunk(1), BlobId([0x44; 32]), [4; 32])
            .unwrap();
        assert_eq!(owner.wal().len(), 2);
        assert!(owner.wal_bytes() <= used + 200);
    }

    #[test]
    fn local_owner_checkpoint_marks_the_interval_start() {
        let base = [entry(0, 0x11, 1)];
        let mut host = MockHost::default();
        let mut owner = LocalOwner::recover(&mut host, region(), 3, 40, &base);
        assert_eq!(owner.last_checkpoint_tick(), 40);
        assert!(!owner.checkpoint_due(crate::state::DEFAULT_CHECKPOINT_INTERVAL));
        owner.set_tick(640);
        assert!(owner.checkpoint_due(crate::state::DEFAULT_CHECKPOINT_INTERVAL));
        let (checkpoint, tree) = owner
            .checkpoint(
                Vec::new(),
                [9; 32],
                PlayerId([1; 16]),
                [0; 32],
                0,
                Signature([0; 64]),
            )
            .unwrap();
        assert_eq!(checkpoint.tick, 640);
        assert_eq!(tree.region, region());
        assert_eq!(owner.last_checkpoint_tick(), 640);
        assert!(!owner.checkpoint_due(crate::state::DEFAULT_CHECKPOINT_INTERVAL));
    }

    #[test]
    fn checkpoint_and_prune_persists_before_trimming_the_wal() {
        let base = [entry(0, 0x11, 1)];
        let mut host = MockHost::default();
        let mut owner = LocalOwner::recover(&mut host, region(), 3, 40, &base);
        assert!(owner.set_tick(41));
        assert!(owner
            .set_chunk(&mut host, ChunkPos { x: 0, z: 0 }, BlobId([0x33; 32]), [3; 32])
            .unwrap());
        assert!(owner
            .set_chunk(&mut host, ChunkPos { x: 1, z: 0 }, BlobId([0x44; 32]), [4; 32])
            .unwrap());
        assert_eq!(owner.wal().len(), 2);

        let mut persisted: Vec<Vec<u8>> = Vec::new();
        let saved = owner
            .checkpoint_and_prune(
                &mut host,
                Vec::new(),
                [7; 32],
                PlayerId([1; 16]),
                [0; 32],
                100,
                Signature([0; 64]),
                2,
                |checkpoint, tree| {
                    let checkpoint_bytes = checkpoint.to_bytes().unwrap();
                    let tree_bytes = tree.to_bytes().unwrap();
                    if crate::cache::sha256(&tree_bytes) != checkpoint.tree.0 {
                        return false;
                    }
                    persisted.push(checkpoint_bytes);
                    persisted.push(tree_bytes);
                    true
                },
            )
            .unwrap();
        let (checkpoint, tree) = saved.expect("persisted checkpoint");
        assert_eq!(checkpoint.tick, 41);
        assert_eq!(checkpoint.epoch, 3);
        assert_eq!(checkpoint.region, region());
        assert_eq!(
            tree.chunks,
            vec![entry(0, 0x33, 3), entry(1, 0x44, 4)]
        );
        assert_eq!(persisted.len(), 2);
        assert_eq!(checkpoint.tree, BlobId(crate::cache::sha256(&persisted[1])));
        // 最后一条记录留着当序号锚点，重启后由它续号。
        assert_eq!(owner.wal().len(), 1);
        let summary = &owner.summary()[0];
        assert_eq!((summary.from_seq, summary.to_seq), (2, 2));
        assert_eq!(owner.last_checkpoint_tick(), 41);
        assert!(!owner.checkpoint_due(1));

        // 裁剪后新的变更沿用原来的序号继续写。
        assert!(owner
            .set_chunk(&mut host, ChunkPos { x: 0, z: 0 }, BlobId([0x55; 32]), [5; 32])
            .unwrap());
        assert_eq!(owner.wal().len(), 2);
        let summary = &owner.summary()[0];
        assert_eq!((summary.from_seq, summary.to_seq), (2, 3));
    }

    #[test]
    fn checkpoint_and_prune_keeps_the_wal_when_persisting_fails() {
        let base = [entry(0, 0x11, 1)];
        let mut host = MockHost::default();
        let mut owner = LocalOwner::recover(&mut host, region(), 3, 40, &base);
        assert!(owner.set_tick(41));
        assert!(owner
            .set_chunk(&mut host, ChunkPos { x: 0, z: 0 }, BlobId([0x33; 32]), [3; 32])
            .unwrap());
        assert!(owner
            .set_chunk(&mut host, ChunkPos { x: 1, z: 0 }, BlobId([0x44; 32]), [4; 32])
            .unwrap());
        assert_eq!(owner.wal().len(), 2);

        let saved = owner
            .checkpoint_and_prune(
                &mut host,
                Vec::new(),
                [7; 32],
                PlayerId([1; 16]),
                [0; 32],
                100,
                Signature([0; 64]),
                2,
                |_, _| false,
            )
            .unwrap();
        assert!(saved.is_none());
        assert_eq!(owner.wal().len(), 2);
        assert_eq!(owner.last_checkpoint_tick(), 40);
        assert!(owner.checkpoint_due(1));

        // 落盘成功后再调一次，只留最后一条记录当锚点，周期起点推进。
        let saved = owner
            .checkpoint_and_prune(
                &mut host,
                Vec::new(),
                [7; 32],
                PlayerId([1; 16]),
                [0; 32],
                100,
                Signature([0; 64]),
                2,
                |_, _| true,
            )
            .unwrap();
        assert!(saved.is_some());
        assert_eq!(owner.wal().len(), 1);
        let summary = &owner.summary()[0];
        assert_eq!((summary.from_seq, summary.to_seq), (2, 2));
        assert_eq!(owner.last_checkpoint_tick(), 41);
        assert!(!owner.checkpoint_due(1));
    }

    #[test]
    fn checkpoint_and_prune_only_removes_confirmed_records() {
        let base = [entry(0, 0x11, 1)];
        let mut host = MockHost::default();
        let mut owner = LocalOwner::recover(&mut host, region(), 3, 40, &base);
        assert!(owner.set_tick(41));
        for (index, blob) in [(0, 0x33u8), (1, 0x44), (2, 0x55)] {
            assert!(owner
                .set_chunk(
                    &mut host,
                    ChunkPos { x: index, z: 0 },
                    BlobId([blob; 32]),
                    [blob; 32]
                )
                .unwrap());
        }
        assert_eq!(owner.wal().len(), 3);
        // 只确认到 seq 1：裁掉 1，seq 2、3 留着。
        let saved = owner
            .checkpoint_and_prune(
                &mut host,
                Vec::new(),
                [7; 32],
                PlayerId([1; 16]),
                [0; 32],
                100,
                Signature([0; 64]),
                1,
                |_, _| true,
            )
            .unwrap();
        assert!(saved.is_some());
        assert_eq!(owner.wal().len(), 2);
        let summaries = owner.summary();
        assert_eq!(
            (summaries[0].from_seq, summaries[0].to_seq),
            (2, 3)
        );
        // 确认到 3：最后一条 seq 3 仍留着当锚点。
        let saved = owner
            .checkpoint_and_prune(
                &mut host,
                Vec::new(),
                [7; 32],
                PlayerId([1; 16]),
                [0; 32],
                200,
                Signature([0; 64]),
                3,
                |_, _| true,
            )
            .unwrap();
        assert!(saved.is_some());
        assert_eq!(owner.wal().len(), 1);
        let summaries = owner.summary();
        assert_eq!(
            (summaries[0].from_seq, summaries[0].to_seq),
            (3, 3)
        );
    }

    #[test]
    fn prune_keeps_the_sequence_across_restart() {
        let base = [entry(0, 0x11, 1)];
        let mut host = MockHost::default();
        let mut owner = LocalOwner::recover(&mut host, region(), 3, 40, &base);
        assert!(owner.set_tick(41));
        assert!(owner
            .set_chunk(&mut host, ChunkPos { x: 0, z: 0 }, BlobId([0x33; 32]), [3; 32])
            .unwrap());
        assert!(owner
            .set_chunk(&mut host, ChunkPos { x: 1, z: 0 }, BlobId([0x44; 32]), [4; 32])
            .unwrap());
        let (checkpoint, tree) = owner
            .checkpoint_and_prune(
                &mut host,
                Vec::new(),
                [7; 32],
                PlayerId([1; 16]),
                [0; 32],
                100,
                Signature([0; 64]),
                2,
                |_, _| true,
            )
            .unwrap()
            .expect("checkpoint");
        assert_eq!(owner.wal().len(), 1);

        // 进程重启：用检查点 tree 当基线，WAL 里的锚点让序号接着走。
        let mut restarted =
            LocalOwner::recover(&mut host, region(), 3, checkpoint.tick, &tree.chunks);
        assert_eq!(restarted.tick(), 41);
        assert_eq!(restarted.wal().len(), 1);
        assert!(restarted
            .set_chunk(&mut host, ChunkPos { x: 2, z: 0 }, BlobId([0x55; 32]), [5; 32])
            .unwrap());
        assert_eq!(restarted.wal().len(), 2);
        let summaries = restarted.summary();
        assert_eq!(
            (summaries[0].from_seq, summaries[0].to_seq),
            (2, 3)
        );
    }

    #[test]
    fn wal_age_limit_stops_writes_until_the_wal_is_pruned() {
        let base = [entry(0, 0x11, 1)];
        let mut host = MockHost::default();
        host.set_clock(0);
        let mut owner =
            LocalOwner::recover(&mut host, region(), 3, 40, &base).with_wal_age_limit(500);
        assert_eq!(owner.wal_age_limit(), Some(500));
        assert_eq!(owner.wal_since_ms(), None);
        assert!(!owner.is_wal_expired(10_000));
        assert!(owner.set_tick(41));

        // 首条记录写入时刻为 now_ms = 1。
        assert!(owner
            .set_chunk(&mut host, ChunkPos { x: 0, z: 0 }, BlobId([0x33; 32]), [3; 32])
            .unwrap());
        assert_eq!(owner.wal_since_ms(), Some(1));
        assert!(!owner.is_wal_expired(500));
        // 上限前一刻（now_ms = 500，距首条 499 毫秒）还能写。
        host.set_clock(499);
        assert!(owner
            .set_chunk(&mut host, ChunkPos { x: 1, z: 0 }, BlobId([0x44; 32]), [4; 32])
            .unwrap());
        assert_eq!(owner.wal().len(), 2);
        // 到上限（500 毫秒）后拒绝新写入，WAL 与区块表不变。
        host.set_clock(500);
        let error = owner
            .set_chunk(&mut host, ChunkPos { x: 2, z: 0 }, BlobId([0x55; 32]), [5; 32])
            .unwrap_err();
        assert!(matches!(
            error,
            WalError::Expired {
                since_ms: 1,
                now_ms: 501,
                limit_ms: 500
            }
        ));
        assert_eq!(owner.wal().len(), 2);
        assert_eq!(owner.chunk(ChunkPos { x: 2, z: 0 }), None);

        // 检查点落盘并裁剪后重新计时。
        let saved = owner
            .checkpoint_and_prune(
                &mut host,
                Vec::new(),
                [7; 32],
                PlayerId([1; 16]),
                [0; 32],
                100,
                Signature([0; 64]),
                2,
                |_, _| true,
            )
            .unwrap();
        assert!(saved.is_some());
        assert_eq!(owner.wal_since_ms(), None);
        assert!(!owner.is_wal_expired(60_000));
        assert!(owner
            .set_chunk(&mut host, ChunkPos { x: 2, z: 0 }, BlobId([0x55; 32]), [5; 32])
            .unwrap());
        assert_eq!(owner.wal_since_ms(), Some(502));
        assert!(!owner.is_wal_expired(1001));
        assert!(owner.is_wal_expired(1002));
    }
}
