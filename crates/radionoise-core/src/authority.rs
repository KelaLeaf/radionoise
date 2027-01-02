//! 权威侧状态机。P1 只管单个加入方的 HELLO、清单、分片与 GRANT。
use serde::{Deserialize, Serialize};

use std::collections::HashMap;

use radionoise_wire::{
    PROTOCOL_VERSION,
    checkpoint::{Checkpoint, Tree, TreeEntry},
    chunking::{Chunking, chunk_list, split},
    messages::{
        AssetReport, BlobChunk, BlobId, BlobReq, CapabilityBitmap, Channel, CheckpointList,
        CheckpointTips, ChunkData, ChunkIndex, ChunkIndexReq, ChunkReq, DivergenceReport, Epoch,
        Grant, Hello, HelloAck, Lease, LeaseKeepalive, ManifestKind, ManifestResp, Message,
        MessageType,
        PatchReq, PatchResp, PlayerId, RegionKey, RejectReason, ResumeDecision, ResumeRange,
        ResumeVerdict, Revoke, RollbackTo, RoomId, SessionTicket, Signature, StateDelta,
        TicketRenew, TickAck, TickDigest, TickRequest,
    },
    patch::diff,
};

use crate::host::Host;
use crate::peer::FETCH_CHUNK_LEN;
use crate::state::{CheckpointGraph, Pruned, RegionState, RetentionPolicy, StateError};
use crate::ticket::{SessionKeys, sign_ticket, verify_checkpoint, verify_identity_bind};

/// 会话票据的时长。
pub const TICKET_TTL_MS: u64 = 10 * 60 * 1000;
/// 等检查点 tree 时最多挂多少个状态增量。20 tick/s 下是 60 秒，超过后不再挂新的，等下一个检查点重新接上。
const PENDING_DELTA_LIMIT: usize = 1200;
/// 权威自身摘要不变时，客户端连续不一致累计到这么多 tick 才判分歧。
/// 默认 40 tick 上报一次，最多约 6 秒；方块变化同步到客户端前的瞬时落后不计。
const DIVERGENCE_GRACE_TICKS: u64 = 100;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthorityConfig {
    pub world_format_version: u64,
    pub server_caps: CapabilityBitmap,
    pub ticket_caps: CapabilityBitmap,
    pub tick_rate: u8,
    pub pinned_score_rule: [u8; 32],
    pub room_id: RoomId,
    /// 票据签名密钥的种子。同一房间的多个会话传入同一个种子，玩家之间才能互验票据；
    /// `None` 时每个核心在首次 `HELLO` 时自取随机密钥。
    pub ticket_seed: Option<[u8; 32]>,
    /// 玩家已固定的长期身份公钥。设置后这条连接只接受这把密钥签的检查点，换钥的绑定被拒。
    pub expected_longterm: Option<[u8; 32]>,
    pub player: PlayerId,
    pub manifest: ManifestResp,
    pub leases: Vec<Grant>,
    pub subscribe_only: Vec<RegionKey>,
    pub tick_budget_ms: u16,
    /// 加入方发 `LEASE_KEEPALIVE` 时把租约延到的时长；到期前一半内的心跳才会触发续期。
    pub lease_ttl_ms: u64,
    pub blobs: Vec<(BlobId, Vec<u8>)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityState {
    Idle,
    Handshaken,
    Refused,
}

impl AuthorityState {
    /// 组件导出用的状态码。
    pub const fn code(self) -> u8 {
        match self {
            Self::Idle => 0,
            Self::Handshaken => 1,
            Self::Refused => 2,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorityError {
    WrongState {
        state: AuthorityState,
        message: MessageType,
    },
    UnknownBlob(BlobId),
    OutOfRange {
        blob: BlobId,
        offset: u32,
    },
}

/// 权威会话快照的格式版本。
const AUTHORITY_SNAPSHOT_VERSION: u8 = 3;

/// 权威会话快照解不开或版本不认识。
#[derive(Debug, PartialEq, Eq)]
pub enum AuthoritySnapshotError {
    Decode,
    Version(u8),
}

/// 权威已知缺少的内容。区域按坐标排序，blob 按 id 排序；每个租约区域带上区域表 tick
/// 与最近摘要 tick 作诊断。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownMissing {
    /// 每个有效租约区域一条。
    pub regions: Vec<MissingRegion>,
    /// 正在拉取、还没入库的 blob。
    pub pulls: Vec<BlobId>,
}

/// 一个租约区域的缺失情况与 tick 进度。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingRegion {
    pub region: RegionKey,
    pub epoch: Epoch,
    /// 合并到的区域表 tick；空闲 tick 不发增量，可能落后于最新摘要或检查点。
    /// 还没有该 epoch 的区域表时是 `None`。
    pub merged_tick: Option<u64>,
    /// 房主最近一次同 epoch 摘要报告的 tick；没报告过时是 `None`。
    pub reported_tick: Option<u64>,
    /// 该区域当前 tip 引用但本机没有的内容。
    pub blobs: Vec<BlobId>,
}

/// 跨进程保留的那部分会话状态。检查点图、区域表与已存 blob 都不在里面。
#[derive(Serialize, Deserialize)]
struct AuthoritySnapshot {
    version: u8,
    grants: Vec<Grant>,
    issued_epochs: Vec<(RegionKey, u64)>,
    active_leases: Vec<Lease>,
    resumed: Vec<((RegionKey, Epoch), u64)>,
    tick_next: Vec<((RegionKey, Epoch), u64)>,
    tick_actions: Vec<TickRequest>,
    /// 每个区域每个 epoch 的最新检查点 tip（带 tree 条目）。
    tips: Vec<(Checkpoint, Option<Vec<TreeEntry>>)>,
}

pub struct AuthorityCore {
    config: AuthorityConfig,
    state: AuthorityState,
    read_only: bool,
    grants: Vec<Grant>,
    issued_epochs: HashMap<RegionKey, u64>,
    active_leases: HashMap<RegionKey, Lease>,
    digests: HashMap<RegionKey, TickDigest>,
    divergences: HashMap<RegionKey, TickDigest>,
    asset_report: Option<AssetReport>,
    client_caps: CapabilityBitmap,
    /// 给票据签名的密钥；第一次 HELLO 时按宿主随机源生成，不跨进程保留。
    ticket_key: Option<SessionKeys>,
    /// 这条连接在 HELLO 里给的会话公钥；票据续期时写进新票据。
    client_session_pubkey: [u8; 32],
    /// 加入方绑定的长期身份公钥；收到合法的 `LONG_TERM_IDENTITY` 后才有，用来验它的检查点。
    player_longterm: Option<[u8; 32]>,
    /// 因为签名不合格被丢掉的检查点数，调用方用它记警告。
    rejected_checkpoints: u64,
    /// 被拒的长期身份绑定次数（证明不对或与已固定的公钥不一致）。
    rejected_identities: u64,
    stored_blobs: Vec<(BlobId, Vec<u8>)>,
    checkpoints: CheckpointGraph,
    /// RESUME 已经接受的本地 WAL 序号，按 `(region, epoch)` 记。
    resumed: HashMap<(RegionKey, Epoch), u64>,
    /// 每个 `(region, epoch)` 下一个要接的 tick 操作序号。
    tick_next: HashMap<(RegionKey, Epoch), u64>,
    /// 已接受、等适配器执行的 tick 操作，按到达顺序。
    tick_actions: Vec<TickRequest>,
    /// 从状态增量合并出来的区域区块表。
    regions: HashMap<RegionKey, RegionState>,
    /// 当前这轮不一致第一次出现的客户端 tick，用于过滤方块变化同步到客户端前的瞬时差异。
    mismatch_since: HashMap<RegionKey, u64>,
    /// 上次报告时权威自己的区域摘要，用来判断服务端方块是否还在变化。
    own_digests: HashMap<RegionKey, [u8; 32]>,
    /// 自己发出的请求用这个序号；和对端请求的 corr_id 不在一套里。
    next_corr: u32,
    /// 正在从对端拉取的 blob，按目标 blob 记分片进度。
    pulls: HashMap<BlobId, Pull>,
    /// 检查点 tree 还没到、暂时接不上的状态增量，按到达顺序。
    pending_deltas: Vec<StateDelta>,
}

/// 一次从对端拉取 blob 的进度。
#[derive(Default)]
struct Pull {
    corr_id: u32,
    offset: u32,
    part: Vec<u8>,
}

impl AuthorityCore {
    pub fn new(config: AuthorityConfig) -> Self {
        let grants = config.leases.clone();
        let player_longterm = config.expected_longterm;
        Self {
            config,
            state: AuthorityState::Idle,
            read_only: false,
            grants,
            issued_epochs: HashMap::new(),
            active_leases: HashMap::new(),
            digests: HashMap::new(),
            divergences: HashMap::new(),
            asset_report: None,
            client_caps: CapabilityBitmap::NONE,
            ticket_key: None,
            client_session_pubkey: [0; 32],
            player_longterm,
            rejected_checkpoints: 0,
            rejected_identities: 0,
            stored_blobs: Vec::new(),
            checkpoints: CheckpointGraph::new(),
            resumed: HashMap::new(),
            tick_next: HashMap::new(),
            tick_actions: Vec::new(),
            regions: HashMap::new(),
            mismatch_since: HashMap::new(),
            own_digests: HashMap::new(),
            next_corr: 0,
            pulls: HashMap::new(),
            pending_deltas: Vec::new(),
        }
    }

    pub const fn state(&self) -> AuthorityState {
        self.state
    }

    pub const fn read_only(&self) -> bool {
        self.read_only
    }

    /// 最近一次收到的区域摘要。
    pub fn last_digest(&self, region: RegionKey) -> Option<&TickDigest> {
        self.digests.get(&region)
    }

    /// 与宿主自己的区域摘要不一致时，记下那条摘要。宿主给不出摘要时不判断。
    pub fn divergence(&self, region: RegionKey) -> Option<&TickDigest> {
        self.divergences.get(&region)
    }

    pub fn has_divergence(&self, region: RegionKey) -> bool {
        self.divergences.contains_key(&region)
    }

    /// 最近一次摘要报告不一致、但还没累计到判成分歧。
    pub fn digest_mismatch_pending(&self, region: RegionKey) -> bool {
        self.mismatch_since.contains_key(&region) && !self.divergences.contains_key(&region)
    }

    pub fn divergence_count(&self) -> usize {
        self.divergences.len()
    }

    /// 客户端最近一次资源包安装回报。
    pub const fn last_asset_report(&self) -> Option<&AssetReport> {
        self.asset_report.as_ref()
    }

    /// 加入方 HELLO 里的能力位（权威据此决定是否合并载荷）。
    /// 加入方在 `HELLO` 里给的会话公钥；`HELLO` 之前是全零。
    pub const fn client_session_pubkey(&self) -> [u8; 32] {
        self.client_session_pubkey
    }

    /// 这条连接绑定的长期身份公钥。
    pub const fn player_longterm_pubkey(&self) -> Option<[u8; 32]> {
        self.player_longterm
    }

    /// 因为签名不合格被丢掉的检查点数。
    pub const fn rejected_checkpoint_count(&self) -> u64 {
        self.rejected_checkpoints
    }

    /// 被拒的长期身份绑定次数。
    pub const fn rejected_identity_count(&self) -> u64 {
        self.rejected_identities
    }

    pub const fn client_caps(&self) -> CapabilityBitmap {
        self.client_caps
    }

    pub fn checkpoints(&self) -> &CheckpointGraph {
        &self.checkpoints
    }

    /// 把会话里需要跨进程保留的状态序列化：剩余租约队列、已发出 epoch、当前租约、
    /// RESUME 已接受序号、tick 下一个序号、待执行操作，以及每个区域每个 epoch 的最新检查点
    /// tip 与它的 tree 条目。按固定顺序编码，同样的状态得到同样的字节。更早的检查点历史、
    /// 区域表、已存 blob 与连接能力不在快照里；恢复后连接回到 `Idle`，等玩家重新 `HELLO`。
    pub fn snapshot(&self) -> Vec<u8> {
        let mut issued_epochs: Vec<(RegionKey, u64)> = self
            .issued_epochs
            .iter()
            .map(|(region, epoch)| (*region, *epoch))
            .collect();
        issued_epochs.sort_by_key(|(region, _)| (region.x, region.z));
        let mut active_leases: Vec<Lease> = self.active_leases.values().cloned().collect();
        active_leases.sort_by_key(|lease| (lease.region.x, lease.region.z));
        let mut resumed: Vec<((RegionKey, Epoch), u64)> = self
            .resumed
            .iter()
            .map(|((region, epoch), seq)| ((*region, *epoch), *seq))
            .collect();
        resumed.sort_by_key(|((region, epoch), _)| (region.x, region.z, *epoch));
        let mut tick_next: Vec<((RegionKey, Epoch), u64)> = self
            .tick_next
            .iter()
            .map(|((region, epoch), seq)| ((*region, *epoch), *seq))
            .collect();
        tick_next.sort_by_key(|((region, epoch), _)| (region.x, region.z, *epoch));
        let snapshot = AuthoritySnapshot {
            version: AUTHORITY_SNAPSHOT_VERSION,
            grants: self.grants.clone(),
            issued_epochs,
            active_leases,
            resumed,
            tick_next,
            tick_actions: self.tick_actions.clone(),
            tips: self.checkpoints.snapshot_tips(),
        };
        postcard::to_allocvec(&snapshot).expect("authority snapshot encodes")
    }

    /// 用快照恢复会话的动态状态。静态配置（清单、能力位、内容 blob 等）仍取自 `config`；
    /// 恢复后处于 `Idle`，玩家重新 `HELLO` 才能回到 `Handshaken`。
    pub fn restore(
        config: AuthorityConfig,
        bytes: &[u8],
    ) -> Result<Self, AuthoritySnapshotError> {
        let snapshot: AuthoritySnapshot =
            postcard::from_bytes(bytes).map_err(|_| AuthoritySnapshotError::Decode)?;
        if snapshot.version != AUTHORITY_SNAPSHOT_VERSION {
            return Err(AuthoritySnapshotError::Version(snapshot.version));
        }
        let mut core = Self::new(config);
        core.grants = snapshot.grants;
        core.issued_epochs = snapshot.issued_epochs.into_iter().collect();
        core.active_leases = snapshot
            .active_leases
            .into_iter()
            .map(|lease| (lease.region, lease))
            .collect();
        core.resumed = snapshot.resumed.into_iter().collect();
        core.tick_next = snapshot.tick_next.into_iter().collect();
        core.tick_actions = snapshot.tick_actions;
        core.checkpoints.restore_tips(snapshot.tips);
        Ok(core)
    }

    /// 存一个可供 `BLOB_REQ` 取的对象（P2 状态对象）。内容地址与字节不符时不存。
    pub fn store_blob(&mut self, blob: BlobId, data: Vec<u8>) -> bool {
        if crate::cache::sha256(&data) != blob.0 {
            return false;
        }
        if !self.stored_blobs.iter().any(|(id, _)| *id == blob) {
            self.stored_blobs.push((blob, data));
        }
        true
    }

    /// 把一个已存的 blob 认作检查点或 tree 并入检查点图，返回它是否在图中。
    /// 只存了 tree 字节、图里还没有 tree 条目时用。
    pub fn ingest_stored(&mut self, blob: BlobId) -> bool {
        if self.checkpoints.checkpoint(blob).is_some()
            || self.checkpoints.tree_entries(blob).is_some()
        {
            return true;
        }
        let Some(data) = self.find_blob(blob).map(<[u8]>::to_vec) else {
            return false;
        };
        self.checkpoints.ingest_blob(blob, &data, None);
        self.checkpoints.checkpoint(blob).is_some()
            || self.checkpoints.tree_entries(blob).is_some()
    }

    /// 当前有效的租约。
    pub fn active_lease(&self, region: RegionKey) -> Option<&Lease> {
        self.active_leases.get(&region)
    }

    /// 当前全部有效租约，按区域排序。
    pub fn active_leases(&self) -> Vec<Lease> {
        let mut leases: Vec<Lease> = self.active_leases.values().cloned().collect();
        leases.sort_by_key(|lease| (lease.region.x, lease.region.z));
        leases
    }

    /// 某区域最近发出的 epoch；从没发过时返回 `None`。新租约的 epoch 要比它大。
    pub fn issued_epoch(&self, region: RegionKey) -> Option<u64> {
        self.issued_epochs.get(&region).copied()
    }

    /// 配置里给的心跳续期时长。
    pub const fn lease_ttl_ms(&self) -> u64 {
        self.config.lease_ttl_ms
    }

    /// 授予或更新一个租约，并发一条包含全部有效租约的 `GRANT`。同一区域的 epoch 必须比上次大。
    pub fn grant(&mut self, host: &mut impl Host, lease: Lease) -> bool {
        let last = self.issued_epochs.get(&lease.region).copied().unwrap_or(0);
        if lease.epoch <= last {
            return false;
        }
        let region = lease.region;
        self.issued_epochs.insert(region, lease.epoch);
        self.active_leases.insert(region, lease);
        // 换 epoch 后旧区块表接不上新所有者的增量，等新检查点重建；旧 epoch 的待执行
        // 操作与序号也不再生效。
        self.regions.remove(&region);
        self.pending_deltas.retain(|delta| delta.region != region);
        self.tick_actions
            .retain(|request| request.region != region);
        self.tick_next.retain(|(tick_region, _), _| *tick_region != region);
        self.divergences.remove(&region);
        self.mismatch_since.remove(&region);
        self.own_digests.remove(&region);
        self.send_grant(host);
        self.send_checkpoint_tips(host);
        true
    }

    /// 清单里的每个条目用票据签名密钥签一次；没有签名密钥时原样返回（握手后不会出现）。
    fn signed_manifest(&self) -> ManifestResp {
        let mut manifest = self.config.manifest.clone();
        let Some(keys) = self.ticket_key.as_ref() else {
            return manifest;
        };
        for entry in &mut manifest.logic {
            entry.sig = Signature(keys.sign(&entry.signing_bytes(ManifestKind::Logic)));
        }
        for entry in &mut manifest.assets {
            entry.sig = Signature(keys.sign(&entry.signing_bytes(ManifestKind::Asset)));
        }
        for entry in &mut manifest.data {
            entry.sig = Signature(keys.sign(&entry.signing_bytes(ManifestKind::Data)));
        }
        manifest.sig = Signature(keys.sign(&manifest.signing_bytes()));
        manifest
    }

    /// 撤回一个区域的租约：`epoch` 加一后发 `REVOKE`。没有有效租约时返回 `None`。
    pub fn revoke(&mut self, host: &mut impl Host, region: RegionKey) -> Option<u64> {
        let lease = self.active_leases.remove(&region)?;
        let epoch = self
            .issued_epochs
            .get(&region)
            .copied()
            .unwrap_or(lease.epoch)
            .saturating_add(1);
        self.issued_epochs.insert(region, epoch);
        self.retire_region(region, epoch);
        host.send(Channel::Control, 0, Message::Revoke(Revoke { region, epoch }));
        Some(epoch)
    }

    /// 离开时交出区域：清掉有效租约并推进已发 epoch，不发消息。返回交出的租约。
    pub fn release_lease(&mut self, region: RegionKey) -> Option<Lease> {
        let lease = self.active_leases.remove(&region)?;
        let epoch = self
            .issued_epochs
            .get(&region)
            .copied()
            .unwrap_or(lease.epoch)
            .saturating_add(1);
        self.issued_epochs.insert(region, epoch);
        self.retire_region(region, epoch);
        Some(lease)
    }

    /// 租约失效后，新 epoch 之下的待执行操作与摘要比较都不再生效。
    fn retire_region(&mut self, region: RegionKey, epoch: u64) {
        self.tick_actions
            .retain(|request| request.region != region || request.epoch >= epoch);
        self.divergences.remove(&region);
        self.mismatch_since.remove(&region);
        self.own_digests.remove(&region);
    }

    /// 已接受、还没被适配器取走的 tick 操作。
    pub fn tick_actions(&self) -> &[TickRequest] {
        &self.tick_actions
    }

    /// 取走已接受的 tick 操作，交给适配器执行。
    pub fn take_tick_actions(&mut self) -> Vec<TickRequest> {
        std::mem::take(&mut self.tick_actions)
    }

    /// 某个 `(region, epoch)` 下一个要接的 tick 操作序号；还没接过时返回 `None`。
    pub fn tick_next_seq(&self, region: RegionKey, epoch: Epoch) -> Option<u64> {
        self.tick_next.get(&(region, epoch)).copied()
    }

    /// 移除已过期的租约，返回移除条数。epoch 记录保留，之后的新租约仍要用更大的值。
    pub fn expire_leases(&mut self, now_ms: u64) -> usize {
        let before = self.active_leases.len();
        let now = now_ms as i64;
        let expired: Vec<(RegionKey, Epoch)> = self
            .active_leases
            .iter()
            .filter(|(_, lease)| lease.expires_at <= now)
            .map(|(region, lease)| (*region, lease.epoch))
            .collect();
        self.active_leases.retain(|_, lease| lease.expires_at > now);
        // 租约一过期，旧 epoch 已排队、待适配器取走的操作不再执行，序号也作废。
        if !expired.is_empty() {
            self.tick_actions.retain(|request| {
                !expired
                    .iter()
                    .any(|(region, epoch)| {
                        request.region == *region && request.epoch == *epoch
                    })
            });
            self.tick_next.retain(|(region, epoch), _| {
                !expired
                    .iter()
                    .any(|(expired_region, expired_epoch)| {
                        region == expired_region && epoch == expired_epoch
                    })
            });
            let regions: Vec<RegionKey> = expired.iter().map(|(region, _)| *region).collect();
            self.pending_deltas
                .retain(|delta| !regions.contains(&delta.region));
        }
        before - self.active_leases.len()
    }

    /// 给有效租约续期：所有者必须一致，新到期时间要比当前更晚。`epoch` 不变，重发完整的 `GRANT`。
    pub fn renew(
        &mut self,
        host: &mut impl Host,
        region: RegionKey,
        owner: PlayerId,
        expires_at: i64,
    ) -> bool {
        let now = host.now_ms() as i64;
        let Some(lease) = self.active_leases.get_mut(&region) else {
            return false;
        };
        if lease.owner_uuid != owner || lease.expires_at <= now || expires_at <= lease.expires_at {
            return false;
        }
        lease.expires_at = expires_at;
        self.send_grant(host);
        true
    }

    /// 心跳续租：租约有效、owner 是这条连接的玩家、epoch 一致，且剩余寿命不到一半时，
    /// 把到期时间延到当前时间加 `lease_ttl_ms` 并重发完整 `GRANT`。其余心跳不产生回包。
    fn on_lease_keepalive(&mut self, host: &mut impl Host, keepalive: LeaseKeepalive) {
        let Some(lease) = self.active_leases.get(&keepalive.region) else {
            return;
        };
        if lease.owner_uuid != self.config.player || lease.epoch != keepalive.epoch {
            return;
        }
        let now = host.now_ms() as i64;
        let ttl = self.config.lease_ttl_ms as i64;
        if lease.expires_at.saturating_sub(now) >= ttl / 2 {
            return;
        }
        self.renew(
            host,
            keepalive.region,
            self.config.player,
            now.saturating_add(ttl),
        );
    }

    fn send_grant(&mut self, host: &mut impl Host) {
        let mut leases: Vec<Lease> = self.active_leases.values().cloned().collect();
        leases.sort_by_key(|lease| (lease.region.x, lease.region.z));
        host.send(
            Channel::Control,
            0,
            Message::Grant(Grant {
                leases,
                subscribe_only: self.config.subscribe_only.clone(),
                tick_budget_ms: self.config.tick_budget_ms,
            }),
        );
    }

    fn record_grant(&mut self, grant: &Grant) {
        for lease in &grant.leases {
            self.active_leases.insert(lease.region, lease.clone());
            self.issued_epochs.insert(lease.region, lease.epoch);
        }
    }

    pub fn handle(
        &mut self,
        host: &mut impl Host,
        corr_id: u32,
        message: Message,
    ) -> Result<(), AuthorityError> {
        let now = host.now_ms();
        self.expire_leases(now);
        match (self.state, message) {
            (AuthorityState::Idle, Message::Hello(hello)) => {
                self.on_hello(host, corr_id, hello);
                Ok(())
            }
            (AuthorityState::Handshaken, Message::Hello(hello)) => {
                // 重连：换一张新票据，租约、已接受序号与 tick 队列不丢。新会话的 tick 从头数，
                // 摘要比较状态清掉，等新摘要重新建立。
                self.on_hello(host, corr_id, hello);
                self.digests.clear();
                self.divergences.clear();
                self.mismatch_since.clear();
                self.own_digests.clear();
                Ok(())
            }
            (AuthorityState::Handshaken, Message::ManifestPrefetchReq(_req)) => {
                host.send(
                    Channel::Control,
                    corr_id,
                    Message::ManifestResp(self.signed_manifest()),
                );
                Ok(())
            }
            (AuthorityState::Handshaken, Message::ManifestReq(_req)) => {
                host.send(
                    Channel::Control,
                    corr_id,
                    Message::ManifestResp(self.signed_manifest()),
                );
                let grant = if self.read_only {
                    Grant {
                        leases: Vec::new(),
                        subscribe_only: self.config.subscribe_only.clone(),
                        tick_budget_ms: self.config.tick_budget_ms,
                    }
                } else if !self.active_leases.is_empty() {
                    // 重连后再要清单：把仍然有效的租约原样重发。
                    let mut leases: Vec<Lease> = self.active_leases.values().cloned().collect();
                    leases.sort_by_key(|lease| (lease.region.x, lease.region.z));
                    Grant {
                        leases,
                        subscribe_only: self.config.subscribe_only.clone(),
                        tick_budget_ms: self.config.tick_budget_ms,
                    }
                } else {
                    self.grants.pop().unwrap_or(Grant {
                        leases: Vec::new(),
                        subscribe_only: self.config.subscribe_only.clone(),
                        tick_budget_ms: self.config.tick_budget_ms,
                    })
                };
                self.record_grant(&grant);
                host.send(Channel::Control, 0, Message::Grant(grant));
                // 客户端拿到租约后就能按检查点 tree 重挂本机权威，不必等资源包回报。
                self.send_checkpoint_tips(host);
                Ok(())
            }
            (AuthorityState::Handshaken, Message::BlobReq(req)) => self.on_blob_req(host, corr_id, req),
            (AuthorityState::Handshaken, Message::BlobChunk(chunk)) => {
                self.on_blob_chunk(host, corr_id, chunk);
                Ok(())
            }
            (AuthorityState::Handshaken, Message::ChunkIndexReq(req)) => {
                self.on_chunk_index_req(host, corr_id, req)
            }
            (AuthorityState::Handshaken, Message::ChunkReq(req)) => {
                self.on_chunk_req(host, corr_id, req)
            }
            (AuthorityState::Handshaken, Message::PatchReq(req)) => {
                self.on_patch_req(host, corr_id, req)
            }
            (AuthorityState::Handshaken, Message::TickRequest(request)) => {
                let accepted = self.accept_tick_request(&request);
                host.send(
                    Channel::Control,
                    corr_id,
                    Message::TickAck(TickAck {
                        region: request.region,
                        epoch: request.epoch,
                        seq: request.seq,
                        accepted,
                    }),
                );
                Ok(())
            }
            (AuthorityState::Handshaken, Message::TickDigest(digest)) => {
                if !crate::ticket::verify_signature(
                    &self.client_session_pubkey,
                    &digest.signing_bytes(),
                    &digest.sig.0,
                ) {
                    return Ok(());
                }
                let Some(lease) = self.active_leases.get(&digest.region) else {
                    return Ok(());
                };
                if lease.epoch != digest.epoch {
                    return Ok(());
                }
                // 同一 epoch 内只收比上一条更新的 tick；重复与迟到的旧摘要不改变任何状态。
                if self
                    .digests
                    .get(&digest.region)
                    .is_some_and(|last| last.epoch == digest.epoch && digest.tick <= last.tick)
                {
                    return Ok(());
                }
                if let Some(own) = host.state_hash(digest.region) {
                    let previous_own = self.own_digests.insert(digest.region, own);
                    if own != digest.state_hash {
                        // 方块变化同步到客户端需要一个往返，单次不一致只先记下。相邻两次报告
                        // 之间权威自己的摘要也变了（方块还在持续变化）时重新计时；摘要稳定后
                        // 不一致累计到 DIVERGENCE_GRACE_TICKS 才判分歧并报告一次，避免每 40 tick 重发。
                        if previous_own == Some(own) {
                            let since = *self
                                .mismatch_since
                                .entry(digest.region)
                                .or_insert(digest.tick);
                            if digest.tick.saturating_sub(since) < DIVERGENCE_GRACE_TICKS {
                                // 还在宽限期内，等下一次报告。
                                self.own_digests.insert(digest.region, own);
                            }
                        } else {
                            self.mismatch_since.insert(digest.region, digest.tick);
                        }
                        let since = self.mismatch_since.get(&digest.region).copied().unwrap_or(digest.tick);
                        if digest.tick.saturating_sub(since) >= DIVERGENCE_GRACE_TICKS
                            && self
                                .divergences
                                .insert(digest.region, digest.clone())
                                .is_none()
                        {
                            host.send(
                                Channel::Control,
                                0,
                                Message::DivergenceReport(DivergenceReport {
                                    region: digest.region,
                                    epoch: digest.epoch,
                                    from_tick: digest.tick,
                                    authority_hash: own,
                                }),
                            );
                        }
                    } else {
                        self.divergences.remove(&digest.region);
                        self.mismatch_since.remove(&digest.region);
                    }
                }
                self.digests.insert(digest.region, digest);
                Ok(())
            }
            (AuthorityState::Handshaken, Message::CheckpointList(list)) => {
                self.on_checkpoint_list(host, list);
                Ok(())
            }
            (AuthorityState::Handshaken, Message::LeaseKeepalive(keepalive)) => {
                self.on_lease_keepalive(host, keepalive);
                Ok(())
            }
            (AuthorityState::Handshaken, Message::TicketRequest(_)) => {
                // 同一把密钥、同一个会话公钥重签一张新票，有效期从现在重新算。
                let Some(keys) = self.ticket_key.as_ref() else {
                    return Ok(());
                };
                let mut ticket = SessionTicket {
                    uuid: self.config.player,
                    room_id: self.config.room_id,
                    epoch: 1,
                    session_pubkey: self.client_session_pubkey,
                    expires_at: (now + TICKET_TTL_MS) as i64,
                    caps: self.config.ticket_caps,
                    sig: Signature([0; 64]),
                };
                sign_ticket(keys, &mut ticket);
                host.send(
                    Channel::Control,
                    corr_id,
                    Message::TicketRenew(TicketRenew { ticket }),
                );
                Ok(())
            }
            (AuthorityState::Handshaken, Message::AssetReport(report)) => {
                self.asset_report = Some(report);
                // 对端这时已经 Ready，可以服务 BLOB_REQ；把这条连接持有租约的区域的检查点 tip
                // 发过去，并补拉 tip 引用但本机没有的对象。上次没拿到的在这里重试。
                self.send_checkpoint_tips(host);
                self.request_missing_content(host);
                Ok(())
            }
            (AuthorityState::Handshaken, Message::LongTermIdentity(identity)) => {
                if self.client_session_pubkey == [0; 32]
                    || !verify_identity_bind(
                        &identity.pubkey,
                        &self.client_session_pubkey,
                        &identity.proof,
                    )
                    || self
                        .config
                        .expected_longterm
                        .is_some_and(|expected| expected != identity.pubkey)
                {
                    self.rejected_identities += 1;
                } else {
                    self.player_longterm = Some(identity.pubkey);
                }
                Ok(())
            }
            (AuthorityState::Handshaken, Message::CheckpointTips(mut tips)) => {
                // 绑定了长期身份后，这条连接玩家自己签的检查点必须验签通过；别的作者的记录留待
                // 各自绑定验证，这里不拦。
                if let Some(pubkey) = self.player_longterm {
                    let before = tips.tips.len();
                    tips.tips.retain(|checkpoint| {
                        checkpoint.author != self.config.player
                            || (checkpoint.author_pubkey == pubkey
                                && verify_checkpoint(&pubkey, checkpoint))
                    });
                    self.rejected_checkpoints += (before - tips.tips.len()) as u64;
                }
                // 记下 tip，缺的父检查点与 tree 对象向对端拉；tree 进了图后再补它引用的区块快照。
                let wanted = self.checkpoints.insert_tips(tips.region, &tips.tips);
                for blob in wanted {
                    self.request_blob(host, blob);
                }
                self.request_missing_content(host);
                Ok(())
            }
            (AuthorityState::Handshaken, Message::StateDelta(delta)) => {
                self.on_state_delta(host, delta);
                Ok(())
            }
            (AuthorityState::Handshaken, Message::ResumeBegin(begin)) => {
                let decision = self.decide_resume(&begin.wal_summary);
                // 本地权威重进后可能从更早的 tick 续上，旧区域表等下一次检查点重建。
                for range in &begin.wal_summary {
                    self.regions.remove(&range.region);
                    self.pending_deltas.retain(|delta| delta.region != range.region);
                }
                host.send(
                    Channel::Control,
                    corr_id,
                    Message::ResumeVerdict(ResumeVerdict { decision }),
                );
                Ok(())
            }
            (state, message) => Err(AuthorityError::WrongState {
                state,
                message: message.kind(),
            }),
        }
    }

    fn on_hello(&mut self, host: &mut impl Host, corr_id: u32, hello: Hello) {
        self.client_caps = hello.caps;
        if hello.protocol_version != PROTOCOL_VERSION {
            let authority_pubkey = self
                .ticket_key
                .as_ref()
                .map_or([0; 32], SessionKeys::public_key);
            let ack = HelloAck {
                accepted: false,
                reject_reason: Some(RejectReason::ProtocolMismatch),
                session_ticket: SessionTicket {
                    uuid: self.config.player,
                    room_id: self.config.room_id,
                    epoch: 0,
                    session_pubkey: [0; 32],
                    expires_at: 0,
                    caps: CapabilityBitmap::NONE,
                    sig: Signature([0; 64]),
                },
                pinned_score_rule: self.config.pinned_score_rule,
                server_caps: self.config.server_caps,
                tick_rate: self.config.tick_rate,
                authority_pubkey,
            };
            host.send(Channel::Control, corr_id, Message::HelloAck(ack));
            self.state = AuthorityState::Refused;
            return;
        }

        self.read_only = hello.world_format_version != self.config.world_format_version;
        self.client_session_pubkey = hello.session_pubkey;
        // 上一个连接上发起的拉取随连接一起作废；新连接会按缺失内容重新请求。
        self.pulls.clear();
        // 权威密钥只在进程内有效：重启后旧票据验不过，加入方重新 HELLO 会拿到新票据。
        if self.ticket_key.is_none() {
            let seed = match self.config.ticket_seed {
                Some(seed) => seed,
                None => {
                    let mut seed = [0u8; 32];
                    host.random(&mut seed);
                    seed
                }
            };
            self.ticket_key = Some(SessionKeys::from_seed(seed));
        }
        let authority_pubkey = self
            .ticket_key
            .as_ref()
            .map_or([0; 32], SessionKeys::public_key);
        let mut ticket = SessionTicket {
            uuid: self.config.player,
            room_id: self.config.room_id,
            epoch: 1,
            session_pubkey: hello.session_pubkey,
            expires_at: (host.now_ms() + TICKET_TTL_MS) as i64,
            caps: self.config.ticket_caps,
            sig: Signature([0; 64]),
        };
        if let Some(keys) = self.ticket_key.as_ref() {
            sign_ticket(keys, &mut ticket);
        }
        let ack = HelloAck {
            accepted: true,
            reject_reason: None,
            session_ticket: ticket,
            pinned_score_rule: self.config.pinned_score_rule,
            server_caps: self.config.server_caps,
            tick_rate: self.config.tick_rate,
            authority_pubkey,
        };
        host.send(Channel::Control, corr_id, Message::HelloAck(ack));
        self.state = AuthorityState::Handshaken;
    }

    fn on_blob_req(
        &mut self,
        host: &mut impl Host,
        corr_id: u32,
        req: BlobReq,
    ) -> Result<(), AuthorityError> {
        let found = self
            .config
            .blobs
            .iter()
            .chain(self.stored_blobs.iter())
            .find(|(blob, _)| *blob == req.blob);
        let Some((_, data)) = found else {
            // 没有这个对象时回空片，和 PeerCore 的处理一致：对方放弃这次拉取。
            host.send(
                Channel::Control,
                corr_id,
                Message::BlobChunk(BlobChunk {
                    blob: req.blob,
                    offset: req.offset,
                    data: Vec::new(),
                    last: true,
                }),
            );
            return Ok(());
        };
        let offset = req.offset as usize;
        if offset > data.len() {
            host.send(
                Channel::Control,
                corr_id,
                Message::BlobChunk(BlobChunk {
                    blob: req.blob,
                    offset: req.offset,
                    data: Vec::new(),
                    last: true,
                }),
            );
            return Ok(());
        }
        let end = offset.saturating_add(req.len as usize).min(data.len());
        let chunk = BlobChunk {
            blob: req.blob,
            offset: req.offset,
            data: data[offset..end].to_vec(),
            last: end >= data.len(),
        };
        host.send(Channel::Control, corr_id, Message::BlobChunk(chunk));
        Ok(())
    }

    fn find_blob(&self, blob: BlobId) -> Option<&[u8]> {
        self.config
            .blobs
            .iter()
            .chain(self.stored_blobs.iter())
            .find(|(id, _)| *id == blob)
            .map(|(_, data)| data.as_slice())
    }

    /// 从对端按内容地址拉取一个 blob。已经有这个 blob 或正在拉时返回 `false`。
    pub fn request_blob(&mut self, host: &mut impl Host, blob: BlobId) -> bool {
        if self.find_blob(blob).is_some() || self.pulls.contains_key(&blob) {
            return false;
        }
        // 宿主缓存里已有的对象先入库，省掉一次对端往返。
        let cached = host.cache_read(blob);
        if !cached.is_empty() && self.store_blob(blob, cached) {
            self.ingest_stored(blob);
            return false;
        }
        self.next_corr = self.next_corr.wrapping_add(1).max(1);
        let corr = self.next_corr;
        self.pulls.insert(
            blob,
            Pull {
                corr_id: corr,
                offset: 0,
                part: Vec::new(),
            },
        );
        host.send(
            Channel::Control,
            corr,
            Message::BlobReq(BlobReq {
                blob,
                offset: 0,
                len: FETCH_CHUNK_LEN,
            }),
        );
        true
    }

    /// 是否还在从对端拉这个 blob。
    pub fn is_pulling(&self, blob: BlobId) -> bool {
        self.pulls.contains_key(&blob)
    }

    /// 本机已有（配置或拉取入库）的 blob 内容。
    pub fn stored_blob(&self, blob: BlobId) -> Option<&[u8]> {
        self.find_blob(blob)
    }

    /// 对端回来的分片：按 blob 与 corr 对上正在拉的那次，收齐后核对内容哈希再入库。
    /// 空片表示对端给不出，放弃这次拉取；哈希不符也丢弃，不写进存储。
    fn on_blob_chunk(&mut self, host: &mut impl Host, corr_id: u32, chunk: BlobChunk) {
        let Some(pull) = self.pulls.get_mut(&chunk.blob) else {
            return;
        };
        if pull.corr_id != corr_id || chunk.offset != pull.offset {
            self.pulls.remove(&chunk.blob);
            return;
        }
        if chunk.data.is_empty() {
            self.pulls.remove(&chunk.blob);
            return;
        }
        pull.part.extend_from_slice(&chunk.data);
        pull.offset += chunk.data.len() as u32;
        if !chunk.last {
            let offset = pull.offset;
            let corr = pull.corr_id;
            host.send(
                Channel::Control,
                corr,
                Message::BlobReq(BlobReq {
                    blob: chunk.blob,
                    offset,
                    len: FETCH_CHUNK_LEN,
                }),
            );
            return;
        }
        let Some(pull) = self.pulls.remove(&chunk.blob) else {
            return;
        };
        let data = pull.part;
        if crate::cache::sha256(&data) != chunk.blob.0 {
            return;
        }
        // 对这条连接玩家自己签的检查点记录验签；验不过就不并入图。
        if let Ok(checkpoint) = Checkpoint::from_bytes(&data)
            && checkpoint.author == self.config.player
            && let Some(pubkey) = self.player_longterm
            && (checkpoint.author_pubkey != pubkey || !verify_checkpoint(&pubkey, &checkpoint))
        {
            self.rejected_checkpoints += 1;
            return;
        }
        // 认出是检查点或 tree 就并入图，继续拉它引用的父检查点与 tree。
        let wanted = self.checkpoints.ingest_blob(chunk.blob, &data, None);
        self.store_blob(chunk.blob, data);
        for blob in wanted {
            self.request_blob(host, blob);
        }
        self.retry_pending_deltas(host);
    }

    /// 已接受的本地 WAL 序号；测试与调用方用它看对账进度。
    pub fn resumed_seq(&self, region: RegionKey, epoch: Epoch) -> Option<u64> {
        self.resumed.get(&(region, epoch)).copied()
    }

    /// 回滚点：该区域已知检查点里最新的 tick；没有检查点时用 0。
    fn rollback_tick(&self, region: RegionKey) -> u64 {
        self.checkpoints.latest_tick(region).unwrap_or(0)
    }

    /// 本地 WAL 摘要的裁决。规则见 `radionoise-wire-protocol.md` §9.3：
    /// 区域有有效租约且 owner 是别的玩家就拒绝；epoch 与当前已发出的不一致也拒绝；
    /// 序号与已接受的前缀之间有缺口就部分接受。
    fn decide_resume(&mut self, ranges: &[ResumeRange]) -> ResumeDecision {
        let mut updates: Vec<((RegionKey, Epoch), u64)> = Vec::new();
        for range in ranges {
            if range.from_seq == 0 || range.from_seq > range.to_seq {
                return ResumeDecision::Reject {
                    rollback_to_tick: self.rollback_tick(range.region),
                };
            }
            let current = if let Some(lease) = self.active_leases.get(&range.region) {
                // 区域正被别人租着时，这条连接没有对账资格。
                if lease.owner_uuid != self.config.player {
                    return ResumeDecision::Reject {
                        rollback_to_tick: self.rollback_tick(range.region),
                    };
                }
                lease.epoch
            } else if let Some(epoch) = self.issued_epochs.get(&range.region).copied() {
                epoch
            } else {
                return ResumeDecision::Reject {
                    rollback_to_tick: self.rollback_tick(range.region),
                };
            };
            if range.epoch != current {
                return ResumeDecision::Reject {
                    rollback_to_tick: self.rollback_tick(range.region),
                };
            }
            let acked = self
                .resumed
                .get(&(range.region, range.epoch))
                .copied()
                .unwrap_or(0);
            if range.from_seq > acked.saturating_add(1) {
                return ResumeDecision::Partial {
                    from_seq: acked.saturating_add(1),
                };
            }
            updates.push(((range.region, range.epoch), acked.max(range.to_seq)));
        }
        for (key, seq) in updates {
            self.resumed.insert(key, seq);
        }
        ResumeDecision::Accept
    }

    /// 合并本地所有者送来的区块粒度状态增量。没有区域表时先从检查点 tree 建基线；
    /// 该区域必须有有效租约、owner 是这条连接的玩家、epoch 与租约一致，且 tick 接得上。
    /// 新引用的区块快照 blob 向发送方拉取。
    fn on_state_delta(&mut self, host: &mut impl Host, delta: StateDelta) {
        if self.try_merge_delta(host, &delta) {
            return;
        }
        if self.pending_deltas.len() >= PENDING_DELTA_LIMIT {
            return;
        }
        let chained = self.pending_deltas.iter().any(|pending| {
            pending.region == delta.region
                && pending.epoch == delta.epoch
                && pending.to_tick == delta.from_tick
        });
        if chained || self.checkpoints.waiting_tree(delta.region, delta.epoch, delta.from_tick) {
            self.pending_deltas.push(delta);
        }
    }

    /// 尝试合并一条状态增量。返回 `false` 表示检查点的 tree 还没到，这条增量可以挂起等 blob。
    fn try_merge_delta(&mut self, host: &mut impl Host, delta: &StateDelta) -> bool {
        let Some((owner, epoch)) = self
            .active_leases
            .get(&delta.region)
            .map(|lease| (lease.owner_uuid, lease.epoch))
        else {
            return true;
        };
        if owner != self.config.player || epoch != delta.epoch {
            return true;
        }
        if !self.regions.contains_key(&delta.region)
            && !self.baseline_from_checkpoint(delta.region, delta.epoch, delta.from_tick)
        {
            return false;
        }
        let blobs = {
            let Some(region) = self.regions.get_mut(&delta.region) else {
                return true;
            };
            match region.apply_delta(delta) {
                Ok(blobs) => blobs,
                // 检查点之后中间的空转 tick 不发增量，本机区域表会停在更早的 tick。
                // 用 from_tick 的检查点 tree 重建基线再合并；倒退的重复增量直接丢掉。
                Err(StateError::TickGap { expected, got }) if got > expected => {
                    self.regions.remove(&delta.region);
                    if !self.baseline_from_checkpoint(delta.region, delta.epoch, delta.from_tick) {
                        return false;
                    }
                    let Some(region) = self.regions.get_mut(&delta.region) else {
                        return true;
                    };
                    match region.apply_delta(delta) {
                        Ok(blobs) => blobs,
                        Err(_) => return true,
                    }
                }
                Err(_) => return true,
            }
        };
        for blob in blobs {
            if self.find_blob(blob).is_none() {
                self.request_blob(host, blob);
            }
        }
        true
    }

    /// 用 `(region, epoch, tick)` 的检查点 tree 建区域表，tree 条目不在时返回 `false`。
    fn baseline_from_checkpoint(&mut self, region: RegionKey, epoch: Epoch, tick: u64) -> bool {
        let Some(entries) = self
            .checkpoints
            .state_at(region, epoch, tick)
            .map(|entries| entries.to_vec())
        else {
            return false;
        };
        self.regions.insert(
            region,
            RegionState::from_entries(region, epoch, tick, &entries),
        );
        true
    }

    /// 检查点 tree 到达后，把挂起的增量按顺序接上。
    fn retry_pending_deltas(&mut self, host: &mut impl Host) {
        let mut index = 0;
        while index < self.pending_deltas.len() {
            let delta = self.pending_deltas[index].clone();
            if self.try_merge_delta(host, &delta) {
                self.pending_deltas.remove(index);
            } else {
                index += 1;
            }
        }
    }

    /// 合并出来的区域区块表。
    pub fn region_state(&self, region: RegionKey) -> Option<&RegionState> {
        self.regions.get(&region)
    }

    /// 把这条连接持有有效租约的区域里已知的检查点 tip 发给对端，方便对端补齐检查点图与对象。
    fn send_checkpoint_tips(&mut self, host: &mut impl Host) {
        let mut regions: Vec<RegionKey> = self.active_leases.keys().copied().collect();
        regions.sort_by_key(|region| (region.x, region.z));
        for region in regions {
            let tips: Vec<Checkpoint> = self
                .checkpoints
                .tips()
                .into_iter()
                .filter_map(|id| self.checkpoints.checkpoint(id))
                .filter(|checkpoint| checkpoint.region == region)
                .cloned()
                .collect();
            if !tips.is_empty() {
                host.send(
                    Channel::Control,
                    0,
                    Message::CheckpointTips(CheckpointTips { region, tips }),
                );
            }
        }
    }

    /// 检查点图里全部 tip 引用的 blob：每个 tip 的 tree 与已经知道的区块快照。按 id 排序去重；
    /// 不分 epoch，也不看租约。缓存回收用它判断哪些对象还有人引用。
    pub fn referenced_content(&self) -> Vec<BlobId> {
        let mut blobs = Vec::new();
        for id in self.checkpoints.tips() {
            let Some(checkpoint) = self.checkpoints.checkpoint(id) else {
                continue;
            };
            let tree = checkpoint.tree;
            blobs.push(tree);
            for entry in self.tree_content(tree) {
                blobs.push(entry.blob);
            }
        }
        blobs.sort_by_key(|blob| blob.0);
        blobs.dedup();
        blobs
    }

    /// 按保留策略回收检查点图里的旧检查点与 tree，返回删掉的 id。区域表、租约、摘要记录与
    /// 已存对象都不在这里清理；被回收对象的缓存删除由调用方决定。
    pub fn retain_checkpoints(&mut self, policy: &RetentionPolicy) -> Pruned {
        self.checkpoints.retain(policy)
    }

    /// 检查点图里全部 tip 引用但本机没有的 blob：tree 字节不在时只列 tree，tree 已知时列缺失的
    /// 区块快照。按 id 排序去重；不分 epoch，也不看租约。
    pub fn missing_content(&self) -> Vec<BlobId> {
        let mut blobs = Vec::new();
        for id in self.checkpoints.tips() {
            let Some(checkpoint) = self.checkpoints.checkpoint(id) else {
                continue;
            };
            let tree = checkpoint.tree;
            if self.find_blob(tree).is_none() {
                blobs.push(tree);
                continue;
            }
            for entry in self.tree_content(tree) {
                if self.find_blob(entry.blob).is_none() {
                    blobs.push(entry.blob);
                }
            }
        }
        blobs.sort_by_key(|blob| blob.0);
        blobs.dedup();
        blobs
    }

    /// 权威已知缺少的内容：按有效租约区域列出 tip 引用但本机没有的 blob，并带上正在拉取的
    /// blob。每个区域还给出区域表合并到的 tick 与最近摘要 tick；空闲 tick 不发增量后两者可以
    /// 自然相差，差值不代表缺数据。
    pub fn known_missing(&self) -> KnownMissing {
        let mut leases: Vec<&Lease> = self.active_leases.values().collect();
        leases.sort_by_key(|lease| (lease.region.x, lease.region.z));
        let mut regions = Vec::new();
        for lease in leases {
            let region = lease.region;
            let epoch = lease.epoch;
            let merged_tick = self
                .regions
                .get(&region)
                .filter(|state| state.epoch() == epoch)
                .map(RegionState::tick);
            let reported_tick = self
                .digests
                .get(&region)
                .filter(|digest| digest.epoch == epoch)
                .map(|digest| digest.tick);
            let mut blobs = Vec::new();
            for id in self.checkpoints.tips() {
                let Some(checkpoint) = self.checkpoints.checkpoint(id) else {
                    continue;
                };
                if checkpoint.region != region || checkpoint.epoch != epoch {
                    continue;
                }
                let tree = checkpoint.tree;
                if self.find_blob(tree).is_none() {
                    blobs.push(tree);
                    continue;
                }
                for entry in self.tree_content(tree) {
                    if self.find_blob(entry.blob).is_none() {
                        blobs.push(entry.blob);
                    }
                }
            }
            blobs.sort_by_key(|blob| blob.0);
            blobs.dedup();
            regions.push(MissingRegion {
                region,
                epoch,
                merged_tick,
                reported_tick,
                blobs,
            });
        }
        let mut pulls: Vec<BlobId> = self.pulls.keys().copied().collect();
        pulls.sort_by_key(|blob| blob.0);
        KnownMissing { regions, pulls }
    }

    /// 按调用方给出的 blob 列表补拉本机还没有的对象，返回新发出的请求数。
    pub fn request_blobs(&mut self, host: &mut impl Host, blobs: &[BlobId]) -> usize {
        let mut requested = 0;
        for blob in blobs {
            if self.request_blob(host, *blob) {
                requested += 1;
            }
        }
        requested
    }

    /// 一个 tip 的 tree 条目；tree 字节与条目都还没有时为空。
    fn tree_content(&self, tree: BlobId) -> Vec<TreeEntry> {
        self.checkpoints
            .tree_entries(tree)
            .map(<[TreeEntry]>::to_vec)
            .unwrap_or_default()
    }

    /// 把检查点图里最新 tip 缺少的对象向对端补齐：tree 不在就先拉 tree（tree 到了会带回区块快照
    /// 请求），tree 条目已知时直接拉缺的区块快照。对端没有某个对象时回空片，这次拉取就放弃。
    pub fn request_missing_content(&mut self, host: &mut impl Host) {
        for blob in self.missing_content() {
            self.request_blob(host, blob);
        }
    }

    /// 客户端回了本地检查点清单：挑出双方都有的最新一个检查点，没有共同项时以权威已知的最新
    /// 检查点为准，把那一 tick 的 tree blob 发给客户端。只受理有分歧记录的区域的清单。
    fn on_checkpoint_list(&mut self, host: &mut impl Host, list: CheckpointList) {
        let Some(divergence) = self.divergences.get(&list.region) else {
            return;
        };
        if divergence.epoch != list.epoch {
            return;
        }
        let history = self.checkpoints.history(list.region, list.epoch);
        let common = history
            .iter()
            .find(|(_, tick, state_hash, _)| {
                list.marks
                    .iter()
                    .any(|mark| mark.tick == *tick && mark.hash == *state_hash)
            })
            .map(|(_, tick, _, tree)| (*tick, *tree));
        let chosen = common.or_else(|| history.first().map(|(_, tick, _, tree)| (*tick, *tree)));
        if let Some((tick, blob)) = chosen {
            host.send(
                Channel::Control,
                0,
                Message::RollbackTo(RollbackTo {
                    region: list.region,
                    epoch: list.epoch,
                    tick,
                    blob,
                }),
            );
            // 客户端会回到这个检查点的 tick 并从这里重发增量；旧区域表接不上，等 tree 重建。
            self.regions.remove(&list.region);
            self.pending_deltas.retain(|delta| delta.region != list.region);
            if self.checkpoints.tree_entries(blob).is_none() {
                self.request_blob(host, blob);
            }
        }
    }

    /// 用合并出来的区域表生成检查点：tree 存进检查点图与对象存储，检查点作为该区域的新 tip。
    /// 区域表里引用的区块快照 blob 有一个不在本机就返回 `None`，图与 tip 不变。
    /// 检查点本身由调用方交给对端或落盘；有客户端持有该区域租约时是否发布由调用方决定。
    pub fn publish_checkpoint(
        &mut self,
        region: RegionKey,
        parents: Vec<BlobId>,
        state_hash: [u8; 32],
        author: PlayerId,
        author_pubkey: [u8; 32],
        created_ms: u64,
        sig: Signature,
    ) -> Option<Checkpoint> {
        let (epoch, tick, chunks) = {
            let state = self.regions.get(&region)?;
            if state
                .chunks()
                .any(|entry| self.find_blob(entry.blob).is_none())
            {
                return None;
            }
            (
                state.epoch(),
                state.tick(),
                state.chunks().copied().collect::<Vec<_>>(),
            )
        };
        let tree = Tree { region, chunks };
        let tree_bytes = tree.to_bytes().ok()?;
        let tree_id = tree.id().ok()?;
        self.checkpoints.ingest_blob(tree_id, &tree_bytes, None);
        self.store_blob(tree_id, tree_bytes);
        let checkpoint = Checkpoint {
            region,
            epoch,
            tick,
            parents,
            tree: tree_id,
            state_hash,
            created_ms,
            author,
            author_pubkey,
            sig,
        };
        self.checkpoints
            .insert_tips(region, std::slice::from_ref(&checkpoint));
        Some(checkpoint)
    }

    /// 接受一条 tick 操作：必须来自该区域当前有效租约、epoch 一致、序号正好接上。
    /// 序号比下一个小的视为已接受过的重发，再回一次接受；比下一个大的说明前面有缺口，拒绝。
    fn accept_tick_request(&mut self, request: &TickRequest) -> bool {
        if request.seq == 0 {
            return false;
        }
        let Some(lease) = self.active_leases.get(&request.region) else {
            return false;
        };
        if lease.owner_uuid != self.config.player || lease.epoch != request.epoch {
            return false;
        }
        let next = self
            .tick_next
            .entry((request.region, request.epoch))
            .or_insert(1);
        if request.seq < *next {
            return true;
        }
        if request.seq > *next {
            return false;
        }
        *next += 1;
        self.tick_actions.push(request.clone());
        true
    }

    fn on_chunk_index_req(
        &mut self,
        host: &mut impl Host,
        corr_id: u32,
        req: ChunkIndexReq,
    ) -> Result<(), AuthorityError> {
        let Some(data) = self.find_blob(req.blob) else {
            // 空清单表示给不出这个对象，对方放弃这次分块拉取。
            host.send(
                Channel::Control,
                corr_id,
                Message::ChunkIndex(ChunkIndex {
                    blob: req.blob,
                    total_len: 0,
                    chunks: Vec::new(),
                }),
            );
            return Ok(());
        };
        let list = chunk_list(data, Chunking::DEFAULT);
        host.send(
            Channel::Control,
            corr_id,
            Message::ChunkIndex(ChunkIndex {
                blob: req.blob,
                total_len: list.total_len,
                chunks: list.chunks,
            }),
        );
        Ok(())
    }

    fn on_chunk_req(
        &mut self,
        host: &mut impl Host,
        corr_id: u32,
        req: ChunkReq,
    ) -> Result<(), AuthorityError> {
        let Some(data) = self.find_blob(req.blob) else {
            // 给不出就每块回空数据，对方据此退回整块拉取。
            for wanted in req.chunks {
                host.send(
                    Channel::Control,
                    corr_id,
                    Message::ChunkData(ChunkData {
                        blob: req.blob,
                        chunk: wanted,
                        data: Vec::new(),
                    }),
                );
            }
            return Ok(());
        };
        let list = chunk_list(data, Chunking::DEFAULT);
        let parts = split(data, Chunking::DEFAULT);
        for wanted in req.chunks {
            let payload = list
                .chunks
                .iter()
                .position(|id| *id == wanted)
                .map_or_else(Vec::new, |index| parts[index].to_vec());
            host.send(
                Channel::Control,
                corr_id,
                Message::ChunkData(ChunkData {
                    blob: req.blob,
                    chunk: wanted,
                    data: payload,
                }),
            );
        }
        Ok(())
    }

    /// 有基线与目标两个 blob 时回补丁，补丁不比整块小时回空。
    fn on_patch_req(
        &mut self,
        host: &mut impl Host,
        corr_id: u32,
        req: PatchReq,
    ) -> Result<(), AuthorityError> {
        let decline = PatchResp {
            base: req.base,
            blob: req.blob,
            patch: None,
        };
        let (Some(base), Some(target)) = (self.find_blob(req.base), self.find_blob(req.blob))
        else {
            host.send(Channel::Control, corr_id, Message::PatchResp(decline));
            return Ok(());
        };
        if crate::cache::sha256(base) != req.base.0 || crate::cache::sha256(target) != req.blob.0 {
            host.send(Channel::Control, corr_id, Message::PatchResp(decline));
            return Ok(());
        }
        let patch = diff(base, target);
        let useful = patch.encoded_len().is_some_and(|len| len < target.len());
        host.send(
            Channel::Control,
            corr_id,
            Message::PatchResp(PatchResp {
                base: req.base,
                blob: req.blob,
                patch: useful.then_some(patch),
            }),
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::ContentCache;
    use crate::local::{LocalAuthority, RollbackReport, VerdictOutcome};
    use crate::mock::MockHost;
    use crate::peer::{PeerConfig, PeerCore, PeerState};
    use crate::wal::WalError;
    use radionoise_wire::messages::{
        BlobEntry, CheckpointList, CheckpointMark, CheckpointTips, DigestCounts, Lease, LogicEntry,
        LocalMetrics, LongTermIdentity, NatType, Platform, PatchReq, ResumeBegin, ResumeDecision,
        ResumeRange, RollbackTo, StateDelta, TickRequest,
    };
    use radionoise_wire::checkpoint::{Checkpoint, ChunkPos, Tree, TreeEntry};

    fn peer_id() -> PlayerId {
        PlayerId([7; 16])
    }

    /// 用一把测试长期身份给检查点补上作者公钥与签名。
    fn signed(mut checkpoint: Checkpoint, seed: [u8; 32]) -> Checkpoint {
        let keys = SessionKeys::from_seed(seed);
        checkpoint.author_pubkey = keys.public_key();
        checkpoint.sig = keys.sign_checkpoint(&checkpoint);
        checkpoint
    }

    fn big_asset() -> Vec<u8> {
        (0..300_000u32).map(|i| (i % 251) as u8).collect()
    }

    fn manifest() -> ManifestResp {
        ManifestResp {
            logic: vec![LogicEntry {
                logic_id: "radionoise:core".into(),
                blob: BlobId([1; 32]),
                abi: 1,
                hash: crate::cache::sha256(b"logic-bytes"),
                sig: Signature([0; 64]),
            }],
            assets: vec![BlobEntry {
                blob: BlobId([2; 32]),
                size: 300_000,
                hash: crate::cache::sha256(&big_asset()),
                sig: Signature([0; 64]),
            }],
            data: Vec::new(),
            removed: Vec::new(),
            sig: Signature([0; 64]),
        }
    }

    fn lease() -> Lease {
        Lease {
            region: RegionKey { x: 0, z: 0 },
            owner_uuid: peer_id(),
            epoch: 1,
            expires_at: 1000,
            tick_budget_ms: 50,
            subscribers: Vec::new(),
        }
    }

    fn authority_config() -> AuthorityConfig {
        AuthorityConfig {
            world_format_version: 26,
            server_caps: CapabilityBitmap::HOST.union(CapabilityBitmap::RELAY),
            ticket_caps: CapabilityBitmap::HOST.union(CapabilityBitmap::SEED),
            tick_rate: 20,
            pinned_score_rule: [9; 32],
            room_id: RoomId([3; 16]),
            ticket_seed: None,
            expected_longterm: None,
            player: peer_id(),
            manifest: manifest(),
            leases: vec![Grant {
                leases: vec![lease()],
                subscribe_only: Vec::new(),
                tick_budget_ms: 50,
            }],
            subscribe_only: vec![RegionKey { x: 0, z: 0 }],
            tick_budget_ms: 50,
            lease_ttl_ms: 30_000,
            blobs: vec![
                (BlobId([1; 32]), b"logic-bytes".to_vec()),
                (BlobId([2; 32]), big_asset()),
            ],
        }
    }

    fn peer_config() -> PeerConfig {
        PeerConfig {
            world_format_version: 26,
            expected_authority: None,
            platform: Platform {
                os: "linux".into(),
                arch: "x86_64".into(),
            },
            caps: CapabilityBitmap::HOST.union(CapabilityBitmap::SEED),
            local_metrics: LocalMetrics {
                cpu_cores: 8,
                mem_mb: 16384,
                uplink_kbps: 50000,
                nat_type: NatType::Open,
            },
            longterm_seed: None,
        }
    }

    fn relay(
        peer_host: &mut MockHost,
        server_host: &mut MockHost,
        authority: &mut AuthorityCore,
        peer: &mut PeerCore,
    ) {
        for _ in 0..64 {
            for (_, corr, msg) in peer_host.take_sent() {
                authority.handle(server_host, corr, msg).unwrap();
            }
            for (_, corr, msg) in server_host.take_sent() {
                peer.handle(peer_host, corr, msg).unwrap();
            }
            if peer_host.sent().is_empty() && server_host.sent().is_empty() {
                break;
            }
        }
    }

    fn chunk_configs() -> (AuthorityConfig, PeerConfig) {
        let mut authority = authority_config();
        authority.server_caps = authority.server_caps.union(CapabilityBitmap::CHUNK);
        authority.ticket_caps = authority.ticket_caps.union(CapabilityBitmap::CHUNK);
        let mut peer = peer_config();
        peer.caps = peer.caps.union(CapabilityBitmap::CHUNK);
        (authority, peer)
    }

    /// 和 `relay` 一样转发，同时统计服务端发出的分块数据字节数。
    fn relay_counting(
        peer_host: &mut MockHost,
        server_host: &mut MockHost,
        authority: &mut AuthorityCore,
        peer: &mut PeerCore,
    ) -> usize {
        let mut chunk_bytes = 0usize;
        for _ in 0..256 {
            for (_, corr, msg) in peer_host.take_sent() {
                authority.handle(server_host, corr, msg).unwrap();
            }
            for (_, corr, msg) in server_host.take_sent() {
                if let Message::ChunkData(data) = &msg {
                    chunk_bytes += data.data.len();
                }
                peer.handle(peer_host, corr, msg).unwrap();
            }
            if peer_host.sent().is_empty() && server_host.sent().is_empty() {
                break;
            }
        }
        chunk_bytes
    }

    #[test]
    fn chunked_fetch_sends_only_missing_chunks() {
        use radionoise_wire::chunking::{Chunking, chunk_list, split};

        // 周期数据插入一段后整段错位，滚动哈希测不出复用，这里用伪随机内容。
        let v1: Vec<u8> = (0..1_000_000u32)
            .map(|i| {
                let mut z = u64::from(i).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                (z ^ (z >> 27)) as u8
            })
            .collect();
        let (mut authority_one, peer_cfg) = chunk_configs();
        authority_one.manifest.assets[0].size = v1.len() as u32;
        authority_one.manifest.assets[0].hash = crate::cache::sha256(&v1);
        authority_one.blobs[1] = (BlobId([2; 32]), v1.clone());
        let mut authority = AuthorityCore::new(authority_one);
        let mut peer = PeerCore::new(peer_cfg.clone(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();

        assert!(peer.start(&mut peer_host));
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);
        assert!(peer.cache().contains(&BlobId([2; 32])));
        let old = chunk_list(&v1, Chunking::DEFAULT);
        assert!(old.chunks.len() > 1, "大 blob 应该切成多块");
        for id in &old.chunks {
            assert!(
                peer_host.chunk(id).is_some(),
                "分块没有落进本机分块存储"
            );
        }

        // 新版：中间插入 64 字节。
        let mut v2 = v1.clone();
        v2.splice(400_000..400_000, vec![0x5a; 64]);
        let new = chunk_list(&v2, Chunking::DEFAULT);
        let old_ids: std::collections::HashSet<BlobId> = old.chunks.iter().copied().collect();
        let expected: usize = split(&v2, Chunking::DEFAULT)
            .iter()
            .zip(&new.chunks)
            .filter(|(_, id)| !old_ids.contains(id))
            .map(|(part, _)| part.len())
            .sum();
        assert!(
            expected < v2.len() / 2,
            "合成数据没有可复用的分块：{expected} / {}",
            v2.len()
        );

        let (mut config_two, _) = chunk_configs();
        config_two.manifest.logic.clear();
        config_two.manifest.assets = vec![BlobEntry {
            blob: BlobId([4; 32]),
            size: v2.len() as u32,
            hash: crate::cache::sha256(&v2),
            sig: Signature([0; 64]),
        }];
        config_two.blobs = vec![(BlobId([4; 32]), v2.clone())];
        let mut authority_two = AuthorityCore::new(config_two);
        let mut peer_two = PeerCore::new(peer_cfg, ContentCache::new());
        peer_two.preload(&mut peer_host);
        assert!(peer_two.start(&mut peer_host));
        let sent = relay_counting(&mut peer_host, &mut server_host, &mut authority_two, &mut peer_two);
        assert_eq!(peer_two.state(), PeerState::Ready);
        assert!(peer_two.cache().contains(&BlobId([4; 32])));
        assert_eq!(sent, expected, "只应传本机没有的分块");
    }

    #[test]
    fn end_to_end_handshake_reaches_ready() {
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();

        assert!(peer.start(&mut peer_host));
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);

        assert_eq!(peer.state(), PeerState::Ready);
        assert_eq!(authority.state(), AuthorityState::Handshaken);
        assert!(!authority.read_only());
        assert_eq!(authority.client_caps(), peer_config().caps);
        let grant = peer.grant().unwrap();
        assert_eq!(grant.leases.len(), 1);
        assert_eq!(grant.leases[0].region, RegionKey { x: 0, z: 0 });
        assert_eq!(grant.leases[0].owner_uuid, peer_id());
        assert!(peer.ticket().is_some());
        assert!(peer.manifest().is_some());
        // 大 blob 走了两段
        assert!(server_host.sent().is_empty());
    }

    #[test]
    fn world_format_mismatch_is_read_only() {
        let mut config = authority_config();
        config.manifest.assets.clear();
        let mut authority = AuthorityCore::new(config);
        // 让加入方的 world_format 与权威不同
        let mut peer_config = peer_config();
        peer_config.world_format_version = 25;
        let mut peer = PeerCore::new(peer_config, ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();

        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);

        assert_eq!(peer.state(), PeerState::Ready);
        assert!(authority.read_only());
        assert!(peer.grant().unwrap().leases.is_empty());
        assert_eq!(peer.grant().unwrap().subscribe_only, vec![RegionKey { x: 0, z: 0 }]);
    }

    #[test]
    fn peer_fetches_stored_blob_after_ready() {
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);

        let data = b"state-chunk-bytes".to_vec();
        let blob = BlobId(crate::cache::sha256(&data));
        assert!(authority.store_blob(blob, data));
        assert_eq!(peer.want(&mut peer_host, &[blob]), 1);
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert!(peer.cache().contains(&blob));
        assert_eq!(peer.state(), PeerState::Ready);
        assert_eq!(peer.want(&mut peer_host, &[blob]), 0);
        assert!(server_host.sent().is_empty());
    }

    #[test]
    fn checkpoint_tips_pull_tree_and_chunks() {
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);

        let region = RegionKey { x: 1, z: 2 };
        let chunk_data = [b"chunk-a".to_vec(), b"chunk-b".to_vec()];
        let chunk_blobs: Vec<BlobId> = chunk_data
            .iter()
            .map(|data| BlobId(crate::cache::sha256(data)))
            .collect();
        for (blob, data) in chunk_blobs.iter().zip(chunk_data.iter()) {
            assert!(authority.store_blob(*blob, data.clone()));
        }
        let tree = Tree {
            region,
            chunks: chunk_blobs
                .iter()
                .enumerate()
                .map(|(i, blob)| TreeEntry {
                    chunk: ChunkPos { x: i as i32, z: 0 },
                    blob: *blob,
                    state: [0; 32],
                })
                .collect(),
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        assert!(authority.store_blob(tree_id, tree_bytes));
        let checkpoint = signed(Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [0; 32],
            created_ms: 1_900_000_000_000,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        }, [0x51; 32]);
        let checkpoint_id = checkpoint.id().unwrap();

        peer.handle(
            &mut peer_host,
            0,
            Message::CheckpointTips(CheckpointTips {
                region,
                tips: vec![checkpoint],
            }),
        )
        .unwrap();
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);

        assert_eq!(peer.checkpoints().tips(), vec![checkpoint_id]);
        assert!(peer.checkpoints().checkpoint(checkpoint_id).is_some());
        assert!(peer.cache().contains(&tree_id));
        for blob in &chunk_blobs {
            assert!(peer.cache().contains(blob));
        }
        assert_eq!(peer.state(), PeerState::Ready);

        let new_data = b"chunk-a-v2".to_vec();
        let new_blob = BlobId(crate::cache::sha256(&new_data));
        assert!(authority.store_blob(new_blob, new_data));
        let delta = StateDelta {
            region,
            epoch: 1,
            from_tick: 40,
            to_tick: 41,
            changes: vec![TreeEntry {
                chunk: ChunkPos { x: 0, z: 0 },
                blob: new_blob,
                state: [1; 32],
            }],
        };
        peer.handle(&mut peer_host, 0, Message::StateDelta(delta.clone()))
            .unwrap();
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert!(peer.cache().contains(&new_blob));
        let state = peer.region_state(region).unwrap();
        assert_eq!(state.tick(), 41);
        assert_eq!(state.chunk(ChunkPos { x: 0, z: 0 }).unwrap().blob, new_blob);
        assert_eq!(
            state.chunk(ChunkPos { x: 1, z: 0 }).unwrap().blob,
            chunk_blobs[1]
        );
        // 同一个 tick 的旧增量不再应用。
        peer.handle(&mut peer_host, 0, Message::StateDelta(delta))
            .unwrap();
        assert_eq!(peer.region_state(region).unwrap().tick(), 41);
        assert!(peer_host.sent().is_empty());
        assert_eq!(peer.state(), PeerState::Ready);
    }

    #[test]
    fn authority_compares_digests_and_records_divergence() {
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);

        let region = RegionKey { x: 0, z: 0 };
        let mut digest = TickDigest {
            region,
            epoch: 1,
            tick: 40,
            state_hash: [0; 32],
            counts: DigestCounts {
                blocks_changed: 0,
                entities: 0,
                fluid_ticks: 0,
                block_ticks: 0,
            },
            sig: Signature([0; 64]),
        };
        // MockHost 的 state_hash 恒为 [0; 32]。
        authority
            .handle(&mut server_host, 0, signed_digest(digest.clone()))
            .unwrap();
        assert!(!authority.has_divergence(region));

        // 单次不一致先记为待确认；累计满 100 tick 才报分歧。
        digest.state_hash = [1; 32];
        digest.tick = 80;
        authority
            .handle(&mut server_host, 0, signed_digest(digest.clone()))
            .unwrap();
        assert!(!authority.has_divergence(region));
        assert!(authority.digest_mismatch_pending(region));
        digest.tick = 140;
        authority
            .handle(&mut server_host, 0, signed_digest(digest.clone()))
            .unwrap();
        assert!(!authority.has_divergence(region));
        digest.tick = 180;
        authority
            .handle(&mut server_host, 0, signed_digest(digest.clone()))
            .unwrap();
        assert!(authority.has_divergence(region));
        assert_eq!(authority.divergence_count(), 1);
        assert!(!authority.digest_mismatch_pending(region));

        digest.state_hash = [0; 32];
        digest.tick = 220;
        authority
            .handle(&mut server_host, 0, signed_digest(digest.clone()))
            .unwrap();
        assert!(!authority.has_divergence(region));
        assert_eq!(authority.last_digest(region).unwrap().tick, 220);

        // 恢复一致后，下一次单次不一致仍只是待确认。
        digest.state_hash = [2; 32];
        digest.tick = 240;
        authority
            .handle(&mut server_host, 0, signed_digest(digest.clone()))
            .unwrap();
        assert!(!authority.has_divergence(region));
        assert!(authority.digest_mismatch_pending(region));

        // 权威自己的摘要每次都在变（方块持续变化）时不累计不一致。
        server_host.set_state_hash(Some([5; 32]));
        digest.state_hash = [6; 32];
        digest.tick = 260;
        authority
            .handle(&mut server_host, 0, signed_digest(digest.clone()))
            .unwrap();
        server_host.set_state_hash(Some([7; 32]));
        digest.state_hash = [8; 32];
        digest.tick = 280;
        authority
            .handle(&mut server_host, 0, signed_digest(digest.clone()))
            .unwrap();
        assert!(!authority.has_divergence(region));

        // 权威摘要稳定后，不一致累计满 100 tick 才判分歧。
        digest.tick = 380;
        authority
            .handle(&mut server_host, 0, signed_digest(digest))
            .unwrap();
        assert!(authority.has_divergence(region));
    }

    #[test]
    fn asset_report_is_recorded_after_handshake() {
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);

        let report = AssetReport {
            assets: vec![BlobId([2; 32])],
            applied: false,
            detail: "missing blob".into(),
        };
        authority
            .handle(&mut server_host, 0, Message::AssetReport(report.clone()))
            .unwrap();
        assert_eq!(authority.last_asset_report(), Some(&report));
    }

    #[test]
    fn revoke_and_regrant_fence_old_epochs() {
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);

        let region = RegionKey { x: 0, z: 0 };
        assert_eq!(peer.grant().unwrap().leases.len(), 1);
        assert_eq!(authority.revoke(&mut server_host, region), Some(2));
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert!(peer.grant().unwrap().leases.is_empty());
        assert!(authority.active_lease(region).is_none());

        let counts = DigestCounts {
            blocks_changed: 0,
            entities: 0,
            fluid_ticks: 0,
            block_ticks: 0,
        };
        let mut digest = TickDigest {
            region,
            epoch: 1,
            tick: 40,
            state_hash: [0; 32],
            counts,
            sig: Signature([0; 64]),
        };
        authority
            .handle(&mut server_host, 0, signed_digest(digest.clone()))
            .unwrap();
        assert!(authority.last_digest(region).is_none());

        let ok = Lease {
            region,
            owner_uuid: peer_id(),
            epoch: 2,
            expires_at: 1000,
            tick_budget_ms: 50,
            subscribers: Vec::new(),
        };
        assert!(!authority.grant(&mut server_host, ok.clone()));
        let next = Lease {
            epoch: 3,
            ..ok
        };
        assert!(authority.grant(&mut server_host, next));
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.grant().unwrap().leases[0].epoch, 3);

        digest.epoch = 3;
        authority
            .handle(&mut server_host, 0, signed_digest(digest))
            .unwrap();
        assert_eq!(authority.last_digest(region).unwrap().epoch, 3);
    }

    #[test]
    fn a_released_lease_frees_the_region_without_a_revoke() {
        let mut authority = AuthorityCore::new(authority_config());
        let mut host = MockHost::default();
        let region = RegionKey { x: 0, z: 0 };
        assert!(authority.grant(&mut host, lease()));
        host.take_sent();
        assert_eq!(authority.active_lease(region).map(|lease| lease.epoch), Some(1));
        let released = authority.release_lease(region).expect("active lease");
        assert_eq!(released.epoch, 1);
        assert!(authority.active_lease(region).is_none());
        assert!(authority.release_lease(region).is_none());
        assert!(host.take_sent().is_empty(), "离开时释放租约不发消息");

        // 释放把已发 epoch 推到 2，重新授予要从 3 开始。
        let mut stale = lease();
        stale.epoch = 2;
        assert!(!authority.grant(&mut host, stale));
        let next = lease();
        let next = Lease { epoch: 3, ..next };
        assert!(authority.grant(&mut host, next));
        assert_eq!(authority.active_lease(region).map(|lease| lease.epoch), Some(3));
        assert_eq!(authority.issued_epoch(region), Some(3));
    }

    #[test]
    fn renew_extends_same_epoch_and_expired_lease_needs_new_epoch() {
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);

        let region = RegionKey { x: 0, z: 0 };
        assert!(!authority.renew(&mut server_host, region, PlayerId([9; 16]), 5000));
        assert!(!authority.renew(&mut server_host, region, peer_id(), 900));
        assert!(authority.renew(&mut server_host, region, peer_id(), 5000));
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        let grant = peer.grant().unwrap();
        assert_eq!(grant.leases[0].epoch, 1);
        assert_eq!(grant.leases[0].expires_at, 5000);

        // 原到期时间 1000 已过，续期后的租约仍能上报摘要。
        server_host.set_clock(3000);
        peer_host.set_clock(3000);
        for _ in 0..40 {
            peer.on_tick(&mut peer_host);
        }
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        let digest = authority.last_digest(region).unwrap();
        assert_eq!(digest.tick, 40);
        assert_eq!(digest.epoch, 1);

        // 续期也过期后，权威在收到下一条消息时释放租约，晚到的摘要不覆盖已有记录。
        let mut late = TickDigest {
            region,
            epoch: 1,
            tick: 80,
            state_hash: [0; 32],
            counts: DigestCounts {
                blocks_changed: 0,
                entities: 0,
                fluid_ticks: 0,
                block_ticks: 0,
            },
            sig: Signature([0; 64]),
        };
        server_host.set_clock(6000);
        authority
            .handle(&mut server_host, 0, signed_digest(late.clone()))
            .unwrap();
        assert!(authority.active_lease(region).is_none());
        assert_eq!(authority.last_digest(region).unwrap().tick, 40);
        assert!(!authority.renew(&mut server_host, region, peer_id(), 9000));

        late.epoch = 2;
        late.tick = 80;
        let next = Lease {
            region,
            owner_uuid: peer_id(),
            epoch: 2,
            expires_at: 9000,
            tick_budget_ms: 50,
            subscribers: Vec::new(),
        };
        assert!(authority.grant(&mut server_host, next));
        authority
            .handle(&mut server_host, 0, signed_digest(late))
            .unwrap();
        assert_eq!(authority.last_digest(region).unwrap().epoch, 2);
        assert_eq!(authority.last_digest(region).unwrap().tick, 80);
    }

    #[test]
    fn protocol_mismatch_refuses() {
        let mut authority = AuthorityCore::new(authority_config());
        let mut host = MockHost::default();
        let hello = Hello {
            protocol_version: PROTOCOL_VERSION + 7,
            host_api_version: 0,
            content_schema_version: 1,
            world_format_version: 26,
            platform: Platform {
                os: "linux".into(),
                arch: "x86_64".into(),
            },
            cache_digest: [0; 32],
            caps: CapabilityBitmap::NONE,
            local_metrics: LocalMetrics {
                cpu_cores: 1,
                mem_mb: 1,
                uplink_kbps: 1,
                nat_type: NatType::Unknown,
            },
            session_pubkey: [0; 32],
        };
        authority.handle(&mut host, 5, Message::Hello(hello)).unwrap();
        assert_eq!(authority.state(), AuthorityState::Refused);
        match host.take_sent().as_slice() {
            [(Channel::Control, 5, Message::HelloAck(ack))] => {
                assert!(!ack.accepted);
                assert_eq!(ack.reject_reason, Some(RejectReason::ProtocolMismatch));
            }
            other => panic!("expected refusing HELLO_ACK, got {other:?}"),
        }
    }

    #[test]
    fn a_missing_blob_gets_an_empty_chunk() {
        let mut authority = AuthorityCore::new(authority_config());
        let mut host = MockHost::default();
        let hello = Hello {
            protocol_version: PROTOCOL_VERSION,
            host_api_version: 0,
            content_schema_version: 1,
            world_format_version: 26,
            platform: Platform {
                os: "linux".into(),
                arch: "x86_64".into(),
            },
            cache_digest: [0; 32],
            caps: CapabilityBitmap::NONE,
            local_metrics: LocalMetrics {
                cpu_cores: 1,
                mem_mb: 1,
                uplink_kbps: 1,
                nat_type: NatType::Unknown,
            },
            session_pubkey: [0; 32],
        };
        authority.handle(&mut host, 1, Message::Hello(hello)).unwrap();
        host.take_sent();
        authority
            .handle(
                &mut host,
                2,
                Message::BlobReq(BlobReq {
                    blob: BlobId([99; 32]),
                    offset: 0,
                    len: 1024,
                }),
            )
            .unwrap();
        match host.take_sent().as_slice() {
            [(Channel::Control, 2, Message::BlobChunk(chunk))] => {
                assert_eq!(chunk.blob, BlobId([99; 32]));
                assert!(chunk.data.is_empty());
                assert!(chunk.last);
            }
            other => panic!("expected an empty BLOB_CHUNK, got {other:?}"),
        }
    }

    #[test]
    fn longterm_identity_is_bound_and_own_checkpoints_are_verified() {
        let identity = SessionKeys::from_seed([0x66; 32]);
        let session = SessionKeys::from_seed([0x77; 32]);
        let mut authority = AuthorityCore::new(authority_config());
        let mut host = MockHost::default();
        let hello = Hello {
            protocol_version: PROTOCOL_VERSION,
            host_api_version: 0,
            content_schema_version: 1,
            world_format_version: 26,
            platform: Platform {
                os: "linux".into(),
                arch: "x86_64".into(),
            },
            cache_digest: [0; 32],
            caps: CapabilityBitmap::NONE,
            local_metrics: LocalMetrics {
                cpu_cores: 1,
                mem_mb: 1,
                uplink_kbps: 1,
                nat_type: NatType::Unknown,
            },
            session_pubkey: session.public_key(),
        };
        authority.handle(&mut host, 1, Message::Hello(hello)).unwrap();
        // 证明签的是另一把会话密钥，不绑定。
        authority
            .handle(
                &mut host,
                0,
                Message::LongTermIdentity(LongTermIdentity {
                    pubkey: identity.public_key(),
                    proof: identity.sign_identity_bind(&[9; 32]),
                }),
            )
            .unwrap();
        assert_eq!(authority.player_longterm_pubkey(), None);
        authority
            .handle(
                &mut host,
                0,
                Message::LongTermIdentity(LongTermIdentity {
                    pubkey: identity.public_key(),
                    proof: identity.sign_identity_bind(&session.public_key()),
                }),
            )
            .unwrap();
        assert_eq!(
            authority.player_longterm_pubkey(),
            Some(identity.public_key())
        );
        host.take_sent();

        let region = RegionKey { x: 0, z: 0 };
        let unsigned = Checkpoint {
            region,
            epoch: 1,
            tick: 10,
            parents: Vec::new(),
            tree: BlobId([3; 32]),
            state_hash: [4; 32],
            created_ms: 5,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        let unsigned_id = unsigned.id().unwrap();
        authority
            .handle(
                &mut host,
                0,
                Message::CheckpointTips(CheckpointTips {
                    region,
                    tips: vec![unsigned.clone()],
                }),
            )
            .unwrap();
        assert!(authority.checkpoints().checkpoint(unsigned_id).is_none());
        assert_eq!(authority.rejected_checkpoint_count(), 1);

        // 换成别的长期密钥签名并改写内置公钥：签名自身能过，公钥与已固定身份不符。
        let other_identity = SessionKeys::from_seed([0x69; 32]);
        let mut foreign = unsigned.clone();
        foreign.author_pubkey = other_identity.public_key();
        foreign.sig = other_identity.sign_checkpoint(&foreign);
        let foreign_id = foreign.id().unwrap();
        authority
            .handle(
                &mut host,
                0,
                Message::CheckpointTips(CheckpointTips {
                    region,
                    tips: vec![foreign],
                }),
            )
            .unwrap();
        assert!(authority.checkpoints().checkpoint(foreign_id).is_none());
        assert_eq!(authority.rejected_checkpoint_count(), 2);

        let mut signed = unsigned;
        signed.author_pubkey = identity.public_key();
        signed.sig = identity.sign_checkpoint(&signed);
        let signed_id = signed.id().unwrap();
        authority
            .handle(
                &mut host,
                0,
                Message::CheckpointTips(CheckpointTips {
                    region,
                    tips: vec![signed],
                }),
            )
            .unwrap();
        assert!(authority.checkpoints().checkpoint(signed_id).is_some());
        assert_eq!(authority.rejected_checkpoint_count(), 2);
    }

    #[test]
    fn an_expected_longterm_key_cannot_be_replaced() {
        let old_identity = SessionKeys::from_seed([0x66; 32]);
        let new_identity = SessionKeys::from_seed([0x67; 32]);
        let session = SessionKeys::from_seed([0x77; 32]);
        let mut config = authority_config();
        config.expected_longterm = Some(old_identity.public_key());
        let mut authority = AuthorityCore::new(config);
        let mut host = MockHost::default();
        let hello = Hello {
            protocol_version: PROTOCOL_VERSION,
            host_api_version: 0,
            content_schema_version: 1,
            world_format_version: 26,
            platform: Platform {
                os: "linux".into(),
                arch: "x86_64".into(),
            },
            cache_digest: [0; 32],
            caps: CapabilityBitmap::NONE,
            local_metrics: LocalMetrics {
                cpu_cores: 1,
                mem_mb: 1,
                uplink_kbps: 1,
                nat_type: NatType::Unknown,
            },
            session_pubkey: session.public_key(),
        };
        authority.handle(&mut host, 1, Message::Hello(hello)).unwrap();
        // 固定的公钥从连接建立时就是可信锚点。
        assert_eq!(
            authority.player_longterm_pubkey(),
            Some(old_identity.public_key())
        );

        authority
            .handle(
                &mut host,
                0,
                Message::LongTermIdentity(LongTermIdentity {
                    pubkey: new_identity.public_key(),
                    proof: new_identity.sign_identity_bind(&session.public_key()),
                }),
            )
            .unwrap();
        assert_eq!(authority.rejected_identity_count(), 1);
        assert_eq!(
            authority.player_longterm_pubkey(),
            Some(old_identity.public_key()),
            "换钥不能替换已经固定的公钥"
        );

        authority
            .handle(
                &mut host,
                0,
                Message::LongTermIdentity(LongTermIdentity {
                    pubkey: old_identity.public_key(),
                    proof: old_identity.sign_identity_bind(&session.public_key()),
                }),
            )
            .unwrap();
        assert_eq!(authority.rejected_identity_count(), 1);
        assert_eq!(
            authority.player_longterm_pubkey(),
            Some(old_identity.public_key())
        );
    }

    #[test]
    fn a_shared_ticket_seed_gives_players_one_authority_identity() {
        let mut issued = Vec::new();
        for seed in [1u8, 2u8] {
            let mut config = authority_config();
            config.player = PlayerId([seed; 16]);
            config.ticket_seed = Some([0x5a; 32]);
            let mut authority = AuthorityCore::new(config);
            let mut host = MockHost::default();
            let hello = Hello {
                protocol_version: PROTOCOL_VERSION,
                host_api_version: 0,
                content_schema_version: 1,
                world_format_version: 26,
                platform: Platform {
                    os: "linux".into(),
                    arch: "x86_64".into(),
                },
                cache_digest: [0; 32],
                caps: CapabilityBitmap::NONE,
                local_metrics: LocalMetrics {
                    cpu_cores: 1,
                    mem_mb: 1,
                    uplink_kbps: 1,
                    nat_type: NatType::Unknown,
                },
                session_pubkey: [seed; 32],
            };
            authority
                .handle(&mut host, 1, Message::Hello(hello))
                .unwrap();
            let ack = match host.take_sent().pop() {
                Some((Channel::Control, 1, Message::HelloAck(ack))) => ack,
                other => panic!("expected HELLO_ACK, got {other:?}"),
            };
            assert!(ack.accepted);
            assert!(crate::ticket::verify_ticket(
                &ack.authority_pubkey,
                &ack.session_ticket
            ));
            assert_eq!(ack.session_ticket.uuid, PlayerId([seed; 16]));
            issued.push(ack);
        }
        assert_eq!(issued[0].authority_pubkey, issued[1].authority_pubkey);
        assert_eq!(
            issued[0].session_ticket.room_id,
            issued[1].session_ticket.room_id
        );
    }

    fn resume(authority: &mut AuthorityCore, ranges: Vec<ResumeRange>) -> ResumeDecision {
        let mut host = MockHost::default();
        authority
            .handle(
                &mut host,
                7,
                Message::ResumeBegin(ResumeBegin {
                    room_id: RoomId([3; 16]),
                    last_seen_epoch: 1,
                    wal_summary: ranges,
                }),
            )
            .unwrap();
        match host.take_sent().pop() {
            Some((_, 7, Message::ResumeVerdict(verdict))) => verdict.decision,
            other => panic!("expected ResumeVerdict with corr 7, got {other:?}"),
        }
    }

    fn ready_authority() -> (AuthorityCore, PeerCore) {
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);
        (authority, peer)
    }

    /// MockHost 的随机是 `0, 1, 2, ...`；会话密钥与它对应，测试里直接按同样的种子复算。
    fn test_session_keys() -> SessionKeys {
        let mut seed = [0u8; 32];
        for (index, byte) in seed.iter_mut().enumerate() {
            *byte = index as u8;
        }
        SessionKeys::from_seed(seed)
    }

    /// 给摘要签上会话密钥再包成消息。
    fn signed_digest(mut digest: TickDigest) -> Message {
        digest.sig = Signature(test_session_keys().sign(&digest.signing_bytes()));
        Message::TickDigest(digest)
    }

    #[test]
    fn resume_accepts_contiguous_ranges_and_reports_gaps() {
        let (mut authority, _peer) = ready_authority();
        let other = RegionKey { x: 5, z: 5 };
        let range = |region: RegionKey, epoch: u64, from: u64, to: u64| ResumeRange {
            region,
            epoch,
            from_seq: from,
            to_seq: to,
        };

        assert_eq!(
            resume(&mut authority, vec![range(RegionKey { x: 0, z: 0 }, 1, 1, 3)]),
            ResumeDecision::Accept
        );
        assert_eq!(
            authority.resumed_seq(RegionKey { x: 0, z: 0 }, 1),
            Some(3)
        );
        // 接上已接受的前缀。
        assert_eq!(
            resume(&mut authority, vec![range(RegionKey { x: 0, z: 0 }, 1, 4, 5)]),
            ResumeDecision::Accept
        );
        assert_eq!(
            authority.resumed_seq(RegionKey { x: 0, z: 0 }, 1),
            Some(5)
        );
        // 中间缺 6，从 6 起由权威重放；已接受的序号不变。
        assert_eq!(
            resume(&mut authority, vec![range(RegionKey { x: 0, z: 0 }, 1, 7, 8)]),
            ResumeDecision::Partial { from_seq: 6 }
        );
        assert_eq!(
            authority.resumed_seq(RegionKey { x: 0, z: 0 }, 1),
            Some(5)
        );
        // 空摘要没有要对账的。
        assert_eq!(resume(&mut authority, Vec::new()), ResumeDecision::Accept);
        // 格式不对、旧 epoch、没发过租约的区域都拒绝。
        assert_eq!(
            resume(&mut authority, vec![range(RegionKey { x: 0, z: 0 }, 1, 0, 2)]),
            ResumeDecision::Reject {
                rollback_to_tick: 0
            }
        );
        assert_eq!(
            resume(&mut authority, vec![range(RegionKey { x: 0, z: 0 }, 1, 4, 2)]),
            ResumeDecision::Reject {
                rollback_to_tick: 0
            }
        );
        assert_eq!(
            resume(&mut authority, vec![range(RegionKey { x: 0, z: 0 }, 0, 1, 2)]),
            ResumeDecision::Reject {
                rollback_to_tick: 0
            }
        );
        assert_eq!(
            resume(&mut authority, vec![range(other, 1, 1, 2)]),
            ResumeDecision::Reject {
                rollback_to_tick: 0
            }
        );
        // 有检查点时回滚点取最新检查点的 tick。
        let checkpoint = Checkpoint {
            region: RegionKey { x: 0, z: 0 },
            epoch: 1,
            tick: 120,
            parents: Vec::new(),
            tree: BlobId([0x77; 32]),
            state_hash: [0; 32],
            created_ms: 0,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        authority
            .checkpoints
            .insert_tips(RegionKey { x: 0, z: 0 }, &[checkpoint]);
        assert_eq!(
            resume(&mut authority, vec![range(RegionKey { x: 0, z: 0 }, 0, 1, 2)]),
            ResumeDecision::Reject {
                rollback_to_tick: 120
            }
        );
    }

    #[test]
    fn resume_is_only_handled_after_handshake() {
        let mut authority = AuthorityCore::new(authority_config());
        let mut host = MockHost::default();
        let err = authority
            .handle(
                &mut host,
                1,
                Message::ResumeBegin(ResumeBegin {
                    room_id: RoomId([3; 16]),
                    last_seen_epoch: 1,
                    wal_summary: Vec::new(),
                }),
            )
            .unwrap_err();
        assert!(matches!(err, AuthorityError::WrongState { .. }));
    }

    #[test]
    fn state_delta_uses_a_patch_for_a_known_base() {
        let region = RegionKey { x: 1, z: 2 };
        let base_data: Vec<u8> = (0..20_000u32)
            .map(|i| {
                let mut z = u64::from(i).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                (z ^ (z >> 27)) as u8
            })
            .collect();
        let mut target_data = base_data.clone();
        target_data.splice(5_000..5_000, vec![0x5a; 32]);
        for byte in &mut target_data[12_000..12_016] {
            *byte ^= 0x33;
        }
        let base_blob = BlobId(crate::cache::sha256(&base_data));
        let target_blob = BlobId(crate::cache::sha256(&target_data));

        let mut config = authority_config();
        config.server_caps = config.server_caps.union(CapabilityBitmap::PATCH);
        config.ticket_caps = config.ticket_caps.union(CapabilityBitmap::PATCH);
        config.manifest = ManifestResp {
            logic: Vec::new(),
            assets: Vec::new(),
            data: Vec::new(),
            removed: Vec::new(),
            sig: Signature([0; 64]),
        };
        let mut authority = AuthorityCore::new(config);
        assert!(authority.store_blob(base_blob, base_data.clone()));
        assert!(authority.store_blob(target_blob, target_data.clone()));

        let mut pc = peer_config();
        pc.caps = pc.caps.union(CapabilityBitmap::PATCH);
        let mut peer = PeerCore::new(pc, ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer_host.seed_cache(base_blob, base_data.clone());
        peer.preload(&mut peer_host);
        assert!(peer.cache().contains(&base_blob));
        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);

        // 让 peer 拿到带区块 A 的检查点与 tree，建立增量基线。
        let tree = Tree {
            region,
            chunks: vec![TreeEntry {
                chunk: ChunkPos { x: 0, z: 0 },
                blob: base_blob,
                state: [1; 32],
            }],
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        assert!(authority.store_blob(tree_id, tree_bytes));
        let checkpoint = signed(Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [0; 32],
            created_ms: 0,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        }, [0x51; 32]);
        peer.handle(
            &mut peer_host,
            0,
            Message::CheckpointTips(CheckpointTips {
                region,
                tips: vec![checkpoint],
            }),
        )
        .unwrap();
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert!(peer.cache().contains(&base_blob));

        let delta = StateDelta {
            region,
            epoch: 1,
            from_tick: 40,
            to_tick: 41,
            changes: vec![TreeEntry {
                chunk: ChunkPos { x: 0, z: 0 },
                blob: target_blob,
                state: [2; 32],
            }],
        };
        peer.handle(&mut peer_host, 0, Message::StateDelta(delta))
            .unwrap();
        let sent = peer_host.take_sent();
        assert_eq!(sent.len(), 1);
        let (corr, request) = match &sent[0] {
            (_, corr, Message::PatchReq(req)) => (*corr, req.clone()),
            other => panic!("expected PatchReq, got {other:?}"),
        };
        assert_eq!(request.base, base_blob);
        assert_eq!(request.blob, target_blob);
        assert!(!peer.cache().contains(&target_blob));

        authority
            .handle(&mut server_host, corr, Message::PatchReq(request))
            .unwrap();
        let replies = server_host.take_sent();
        assert_eq!(replies.len(), 1);
        let Message::PatchResp(resp) = &replies[0].2 else {
            panic!("expected PatchResp, got {:?}", replies[0].2);
        };
        let patch = resp.patch.as_ref().expect("authority should send a patch");
        assert_eq!(resp.base, base_blob);
        assert_eq!(resp.blob, target_blob);
        assert!(
            patch.encoded_len().unwrap() * 20 < target_data.len(),
            "补丁应远小于整块"
        );

        peer.handle(&mut peer_host, 0, Message::PatchResp(resp.clone()))
            .unwrap();
        assert!(peer.cache().contains(&target_blob));
        assert_eq!(peer.state(), PeerState::Ready);
        assert!(peer_host.sent().is_empty(), "套用补丁后不该再拉整块");
    }

    #[test]
    fn patch_request_declines_without_both_blobs_or_when_patch_is_not_smaller() {
        let mut authority = AuthorityCore::new(authority_config());
        let mut host = MockHost::default();
        // 先握手，PatchReq 只在 Handshaken 阶段处理。
        let hello = Hello {
            protocol_version: 1,
            host_api_version: 0,
            content_schema_version: 1,
            world_format_version: 26,
            platform: Platform {
                os: "linux".into(),
                arch: "x86_64".into(),
            },
            cache_digest: [0; 32],
            caps: CapabilityBitmap::NONE,
            local_metrics: LocalMetrics {
                cpu_cores: 1,
                mem_mb: 1,
                uplink_kbps: 1,
                nat_type: NatType::Unknown,
            },
            session_pubkey: [0; 32],
        };
        authority.handle(&mut host, 1, Message::Hello(hello)).unwrap();

        let ask = |authority: &mut AuthorityCore, host: &mut MockHost, base, blob| {
            authority
                .handle(host, 3, Message::PatchReq(PatchReq { base, blob }))
                .unwrap();
            match host.take_sent().pop() {
                Some((_, 3, Message::PatchResp(resp))) => resp,
                other => panic!("expected PatchResp, got {other:?}"),
            }
        };

        let base_blob = BlobId(crate::cache::sha256(b"base"));
        let target_blob = BlobId(crate::cache::sha256(b"target"));
        // 两个都不在配置里。
        let resp = ask(&mut authority, &mut host, base_blob, target_blob);
        assert!(resp.patch.is_none());
        // 只有基线。
        assert!(authority.store_blob(base_blob, b"base".to_vec()));
        let resp = ask(&mut authority, &mut host, base_blob, target_blob);
        assert!(resp.patch.is_none());
        // 两个都有，但补丁（64 字节 id 加操作）比 6 字节的目标大。
        assert!(authority.store_blob(target_blob, b"target".to_vec()));
        let resp = ask(&mut authority, &mut host, base_blob, target_blob);
        assert!(resp.patch.is_none());
    }

    #[test]
    fn tick_actions_require_the_current_lease_and_consecutive_sequence() {
        let (mut authority, _peer) = ready_authority();
        let region = RegionKey { x: 0, z: 0 };
        let mut host = MockHost::default();
        let ask = |authority: &mut AuthorityCore,
                   host: &mut MockHost,
                   region: RegionKey,
                   epoch: u64,
                   seq: u64|
         -> bool {
            authority
                .handle(
                    host,
                    9,
                    Message::TickRequest(TickRequest {
                        region,
                        epoch,
                        seq,
                        tick: 50 + seq,
                        action: vec![seq as u8],
                    }),
                )
                .unwrap();
            match host.take_sent().pop() {
                Some((_, 9, Message::TickAck(ack))) => {
                    assert_eq!(ack.region, region);
                    assert_eq!(ack.epoch, epoch);
                    assert_eq!(ack.seq, seq);
                    ack.accepted
                }
                other => panic!("expected TickAck with corr 9, got {other:?}"),
            }
        };

        // 有效租约、接上的序号：接受并排队。
        assert!(ask(&mut authority, &mut host, region, 1, 1));
        assert_eq!(authority.tick_actions().len(), 1);
        assert_eq!(authority.tick_next_seq(region, 1), Some(2));
        // 重发已接受的序号：再回一次接受，不重复入队。
        assert!(ask(&mut authority, &mut host, region, 1, 1));
        assert_eq!(authority.tick_actions().len(), 1);
        // 超过下一个待接序号：拒绝。
        assert!(!ask(&mut authority, &mut host, region, 1, 3));
        assert_eq!(authority.tick_actions().len(), 1);
        // 旧 epoch、没有租约的区域：拒绝。
        assert!(!ask(&mut authority, &mut host, region, 0, 2));
        assert!(!ask(&mut authority, &mut host, RegionKey { x: 5, z: 5 }, 1, 1));
        assert!(!ask(&mut authority, &mut host, region, 1, 0));
        // 接上后取走动作，交给适配器。
        assert!(ask(&mut authority, &mut host, region, 1, 2));
        let actions = authority.take_tick_actions();
        assert_eq!(actions.len(), 2);
        assert_eq!(actions[0].seq, 1);
        assert_eq!(actions[1].action, vec![2]);
        assert!(authority.tick_actions().is_empty());

        // 撤回后旧 epoch 的待执行动作清掉，新租约下序号重新从 1 开始。
        assert!(ask(&mut authority, &mut host, region, 1, 3));
        assert_eq!(authority.tick_actions().len(), 1);
        let epoch = authority.revoke(&mut host, region).unwrap();
        assert_eq!(epoch, 2);
        assert!(authority.tick_actions().is_empty());
        assert!(!ask(&mut authority, &mut host, region, 1, 4));
        assert!(!ask(&mut authority, &mut host, region, 2, 1));
        assert!(authority.grant(
            &mut host,
            Lease {
                region,
                owner_uuid: peer_id(),
                epoch: 3,
                expires_at: 1000,
                tick_budget_ms: 50,
                subscribers: Vec::new(),
            }
        ));
        assert!(ask(&mut authority, &mut host, region, 3, 1));
        assert_eq!(authority.tick_actions().len(), 1);
        assert!(!ask(&mut authority, &mut host, region, 1, 5));
        assert!(!ask(&mut authority, &mut host, region, 2, 1));
    }

    #[test]
    fn expired_leases_drop_queued_tick_actions_and_sequences() {
        let (mut authority, _peer) = ready_authority();
        let region = RegionKey { x: 0, z: 0 };
        let mut host = MockHost::default();
        let request = |seq: u64| TickRequest {
            region,
            epoch: 1,
            seq,
            tick: 50 + seq,
            action: vec![seq as u8],
        };

        authority
            .handle(&mut host, 9, Message::TickRequest(request(1)))
            .unwrap();
        assert_eq!(authority.tick_actions().len(), 1);
        assert_eq!(authority.tick_next_seq(region, 1), Some(2));
        host.take_sent();

        // 租约到期：已排队、待适配器取走的操作与序号清掉。
        assert_eq!(authority.expire_leases(1000), 1);
        assert!(authority.active_lease(region).is_none());
        assert!(authority.tick_actions().is_empty());
        assert_eq!(authority.tick_next_seq(region, 1), None);

        // 同 epoch 的新请求被拒。
        authority
            .handle(&mut host, 9, Message::TickRequest(request(2)))
            .unwrap();
        let sent = host.take_sent();
        assert!(matches!(
            &sent[0].2,
            Message::TickAck(ack) if !ack.accepted && ack.epoch == 1 && ack.seq == 2
        ));
    }

    #[test]
    fn grant_drops_tick_actions_from_the_previous_epoch() {
        let (mut authority, _peer) = ready_authority();
        let region = RegionKey { x: 0, z: 0 };
        let mut host = MockHost::default();
        authority
            .handle(
                &mut host,
                9,
                Message::TickRequest(TickRequest {
                    region,
                    epoch: 1,
                    seq: 1,
                    tick: 51,
                    action: vec![1],
                }),
            )
            .unwrap();
        assert_eq!(authority.tick_actions().len(), 1);
        host.take_sent();

        // 不经 REVOKE，直接把区域授予新 epoch：旧 epoch 已排队的操作与序号清掉。
        assert!(authority.grant(
            &mut host,
            Lease {
                region,
                owner_uuid: peer_id(),
                epoch: 2,
                expires_at: 5000,
                tick_budget_ms: 50,
                subscribers: Vec::new(),
            }
        ));
        assert!(authority.tick_actions().is_empty());
        assert_eq!(authority.tick_next_seq(region, 1), None);
        assert_eq!(authority.tick_next_seq(region, 2), None);
        host.take_sent();

        authority
            .handle(
                &mut host,
                9,
                Message::TickRequest(TickRequest {
                    region,
                    epoch: 1,
                    seq: 2,
                    tick: 52,
                    action: vec![2],
                }),
            )
            .unwrap();
        let sent = host.take_sent();
        assert!(matches!(&sent[0].2, Message::TickAck(ack) if !ack.accepted));

        authority
            .handle(
                &mut host,
                9,
                Message::TickRequest(TickRequest {
                    region,
                    epoch: 2,
                    seq: 1,
                    tick: 53,
                    action: vec![3],
                }),
            )
            .unwrap();
        let sent = host.take_sent();
        assert!(matches!(&sent[0].2, Message::TickAck(ack) if ack.accepted));
        assert_eq!(authority.tick_actions().len(), 1);
    }

    #[test]
    fn reconnect_keeps_leases_resume_and_tick_queue() {
        let (mut authority, _peer) = ready_authority();
        let region = RegionKey { x: 0, z: 0 };
        let mut host = MockHost::default();

        // 断线前：接受过本地 WAL 与一条 tick 操作。
        assert_eq!(
            resume(
                &mut authority,
                vec![ResumeRange {
                    region,
                    epoch: 1,
                    from_seq: 1,
                    to_seq: 3,
                }]
            ),
            ResumeDecision::Accept
        );
        authority
            .handle(
                &mut host,
                9,
                Message::TickRequest(TickRequest {
                    region,
                    epoch: 1,
                    seq: 1,
                    tick: 50,
                    action: vec![1],
                }),
            )
            .unwrap();
        assert!(matches!(
            host.take_sent().pop(),
            Some((_, 9, Message::TickAck(TickAck { accepted: true, .. })))
        ));

        // 重连：Handshaken 状态也受理新的 HELLO。
        let hello = Hello {
            protocol_version: 1,
            host_api_version: 0,
            content_schema_version: 1,
            world_format_version: 26,
            platform: Platform {
                os: "linux".into(),
                arch: "x86_64".into(),
            },
            cache_digest: [0; 32],
            caps: CapabilityBitmap::NONE,
            local_metrics: LocalMetrics {
                cpu_cores: 1,
                mem_mb: 1,
                uplink_kbps: 1,
                nat_type: NatType::Unknown,
            },
            session_pubkey: [0; 32],
        };
        authority.handle(&mut host, 1, Message::Hello(hello)).unwrap();
        let sent = host.take_sent();
        assert!(matches!(
            &sent[0].2,
            Message::HelloAck(ack) if ack.accepted
        ));
        assert_eq!(authority.state(), AuthorityState::Handshaken);

        // 新客户端重新握手，清单之后拿到的是原租约。
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);
        let grant = peer.grant().unwrap();
        assert_eq!(grant.leases.len(), 1);
        assert_eq!(grant.leases[0].region, region);
        assert_eq!(grant.leases[0].epoch, 1);

        // 权威那边的已接受序号、待执行操作与下一个序号都还在。
        assert_eq!(authority.resumed_seq(region, 1), Some(3));
        assert_eq!(authority.tick_actions().len(), 1);
        assert_eq!(authority.tick_next_seq(region, 1), Some(2));
        let mut host = MockHost::default();
        authority
            .handle(
                &mut host,
                9,
                Message::TickRequest(TickRequest {
                    region,
                    epoch: 1,
                    seq: 2,
                    tick: 51,
                    action: vec![2],
                }),
            )
            .unwrap();
        assert!(matches!(
            host.take_sent().pop(),
            Some((_, 9, Message::TickAck(TickAck { accepted: true, .. })))
        ));
        assert_eq!(authority.tick_actions().len(), 2);
    }

    #[test]
    fn authority_pulls_a_blob_from_a_peer() {
        let (mut authority, mut peer) = ready_authority();
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();

        let data: Vec<u8> = (0..300_000u32)
            .map(|i| {
                let mut z = u64::from(i).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                (z ^ (z >> 27)) as u8
            })
            .collect();
        let blob = BlobId(crate::cache::sha256(&data));
        peer_host.seed_cache(blob, data.clone());

        assert!(authority.request_blob(&mut server_host, blob));
        assert!(authority.is_pulling(blob));
        assert!(!authority.request_blob(&mut server_host, blob));
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert!(!authority.is_pulling(blob));
        assert_eq!(authority.stored_blob(blob), Some(data.as_slice()));
        // 已经有了就不再拉。
        assert!(!authority.request_blob(&mut server_host, blob));

        // 对端没有时回空片，权威放弃这次拉取，不写入。
        let missing = BlobId([0x99; 32]);
        assert!(authority.request_blob(&mut server_host, missing));
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert!(!authority.is_pulling(missing));
        assert!(authority.stored_blob(missing).is_none());
    }

    #[test]
    fn authority_pulls_checkpoint_tree_after_tips() {
        let (mut authority, mut peer) = ready_authority();
        let region = RegionKey { x: 3, z: 4 };
        let entries = vec![TreeEntry {
            chunk: ChunkPos { x: 0, z: 0 },
            blob: BlobId([0x11; 32]),
            state: [1; 32],
        }];
        let tree = Tree {
            region,
            chunks: entries.clone(),
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        let parent = Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [0; 32],
            created_ms: 0,
            author: PlayerId([1; 16]),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        let parent_id = parent.id().unwrap();
        let parent_bytes = parent.to_bytes().unwrap();
        let tip = Checkpoint {
            region,
            epoch: 1,
            tick: 41,
            parents: vec![parent_id],
            tree: tree_id,
            state_hash: [9; 32],
            created_ms: 1,
            author: PlayerId([1; 16]),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };

        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer_host.seed_cache(tree_id, tree_bytes);
        peer_host.seed_cache(parent_id, parent_bytes);
        assert!(authority.stored_blob(tree_id).is_none());
        assert!(authority.stored_blob(parent_id).is_none());

        authority
            .handle(
                &mut server_host,
                7,
                Message::CheckpointTips(CheckpointTips {
                    region,
                    tips: vec![tip],
                }),
            )
            .unwrap();
        assert!(authority.is_pulling(tree_id) || authority.is_pulling(parent_id));
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);

        assert!(authority.stored_blob(tree_id).is_some());
        assert!(authority.stored_blob(parent_id).is_some());
        assert_eq!(
            authority.checkpoints().tree_entries(tree_id),
            Some(entries.as_slice())
        );
        assert_eq!(
            authority.checkpoints().checkpoint(parent_id).unwrap().tick,
            40
        );
        // 父检查点与 tree 都到了，可以按它建增量基线。
        assert_eq!(
            authority.checkpoints().state_at(region, 1, 40),
            Some(entries.as_slice())
        );
    }

    #[test]
    fn authority_merges_state_delta_and_pulls_new_chunks() {
        let region = RegionKey { x: 3, z: 4 };
        let mut config = authority_config();
        config.leases = vec![Grant {
            leases: vec![Lease {
                region,
                owner_uuid: peer_id(),
                epoch: 1,
                expires_at: 1000,
                tick_budget_ms: 50,
                subscribers: Vec::new(),
            }],
            subscribe_only: Vec::new(),
            tick_budget_ms: 50,
        }];
        config.subscribe_only = Vec::new();
        let mut authority = AuthorityCore::new(config);
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);

        // 检查点基线：区块 (0,0) 指向旧快照；tree blob 在加入方缓存里。
        let old_blob = BlobId([0x11; 32]);
        let entries = vec![TreeEntry {
            chunk: ChunkPos { x: 0, z: 0 },
            blob: old_blob,
            state: [1; 32],
        }];
        let tree = Tree {
            region,
            chunks: entries.clone(),
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        let checkpoint = Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [0; 32],
            created_ms: 0,
            author: PlayerId([1; 16]),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };

        // 新快照的内容与地址也只在加入方缓存里，等权威来拉。
        let new_data: Vec<u8> = (0..20_000u32)
            .map(|i| {
                let mut z = u64::from(i).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                (z ^ (z >> 27)) as u8
            })
            .collect();
        let new_blob = BlobId(crate::cache::sha256(&new_data));
        peer_host.seed_cache(tree_id, tree_bytes);
        peer_host.seed_cache(new_blob, new_data);

        authority
            .handle(
                &mut server_host,
                7,
                Message::CheckpointTips(CheckpointTips {
                    region,
                    tips: vec![checkpoint],
                }),
            )
            .unwrap();
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert!(authority.checkpoints().tree_entries(tree_id).is_some());
        assert!(authority.region_state(region).is_none());

        let delta = StateDelta {
            region,
            epoch: 1,
            from_tick: 40,
            to_tick: 41,
            changes: vec![TreeEntry {
                chunk: ChunkPos { x: 0, z: 0 },
                blob: new_blob,
                state: [2; 32],
            }],
        };
        authority
            .handle(&mut server_host, 0, Message::StateDelta(delta.clone()))
            .unwrap();
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        let state = authority.region_state(region).unwrap();
        assert_eq!(state.tick(), 41);
        assert_eq!(
            state.chunk(ChunkPos { x: 0, z: 0 }).unwrap().blob,
            new_blob
        );
        assert!(authority.stored_blob(new_blob).is_some());

        // 同一个 tick 的重复增量、旧 epoch、接不上基线的增量都丢弃。
        authority
            .handle(&mut server_host, 0, Message::StateDelta(delta))
            .unwrap();
        authority
            .handle(
                &mut server_host,
                0,
                Message::StateDelta(StateDelta {
                    region,
                    epoch: 0,
                    from_tick: 41,
                    to_tick: 42,
                    changes: Vec::new(),
                }),
            )
            .unwrap();
        authority
            .handle(
                &mut server_host,
                0,
                Message::StateDelta(StateDelta {
                    region,
                    epoch: 1,
                    from_tick: 39,
                    to_tick: 40,
                    changes: Vec::new(),
                }),
            )
            .unwrap();
        assert_eq!(authority.region_state(region).unwrap().tick(), 41);
    }

    #[test]
    fn state_delta_waits_for_the_checkpoint_tree() {
        let region = RegionKey { x: 3, z: 4 };
        let mut config = authority_config();
        config.leases = vec![Grant {
            leases: vec![Lease {
                region,
                owner_uuid: peer_id(),
                epoch: 1,
                expires_at: 1000,
                tick_budget_ms: 50,
                subscribers: Vec::new(),
            }],
            subscribe_only: Vec::new(),
            tick_budget_ms: 50,
        }];
        config.subscribe_only = Vec::new();
        let mut authority = AuthorityCore::new(config);
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);

        let old_blob = BlobId([0x11; 32]);
        let entries = vec![TreeEntry {
            chunk: ChunkPos { x: 0, z: 0 },
            blob: old_blob,
            state: [1; 32],
        }];
        let tree = Tree {
            region,
            chunks: entries.clone(),
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        let checkpoint = Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [0; 32],
            created_ms: 0,
            author: PlayerId([1; 16]),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        let new_data: Vec<u8> = (0..20_000u32)
            .map(|i| {
                let mut z = u64::from(i).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                (z ^ (z >> 27)) as u8
            })
            .collect();
        let new_blob = BlobId(crate::cache::sha256(&new_data));
        peer_host.seed_cache(tree_id, tree_bytes);
        peer_host.seed_cache(new_blob, new_data);

        // 检查点 tip 刚到、tree 还没拉回来时，同一 tick 的状态增量就已经到了。
        authority
            .handle(
                &mut server_host,
                7,
                Message::CheckpointTips(CheckpointTips {
                    region,
                    tips: vec![checkpoint],
                }),
            )
            .unwrap();
        let delta = StateDelta {
            region,
            epoch: 1,
            from_tick: 40,
            to_tick: 41,
            changes: vec![TreeEntry {
                chunk: ChunkPos { x: 0, z: 0 },
                blob: new_blob,
                state: [2; 32],
            }],
        };
        authority
            .handle(&mut server_host, 0, Message::StateDelta(delta))
            .unwrap();
        assert!(authority.region_state(region).is_none());

        // tree 到达后挂起的增量自动接上，后续增量继续合并。
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        let state = authority.region_state(region).unwrap();
        assert_eq!(state.tick(), 41);
        assert_eq!(
            state.chunk(ChunkPos { x: 0, z: 0 }).unwrap().blob,
            new_blob
        );
        assert!(authority.stored_blob(new_blob).is_some());

        authority
            .handle(
                &mut server_host,
                0,
                Message::StateDelta(StateDelta {
                    region,
                    epoch: 1,
                    from_tick: 41,
                    to_tick: 42,
                    changes: Vec::new(),
                }),
            )
            .unwrap();
        assert_eq!(authority.region_state(region).unwrap().tick(), 42);

        // 同一区域换 epoch 后旧区块表作废；新检查点的 tree 已有，新 epoch 的增量从它重建。
        let lease2 = Lease {
            region,
            owner_uuid: peer_id(),
            epoch: 2,
            expires_at: 2000,
            tick_budget_ms: 50,
            subscribers: Vec::new(),
        };
        assert!(authority.grant(&mut server_host, lease2));
        assert!(authority.region_state(region).is_none());
        let checkpoint2 = Checkpoint {
            region,
            epoch: 2,
            tick: 41,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [0; 32],
            created_ms: 0,
            author: PlayerId([1; 16]),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        authority
            .handle(
                &mut server_host,
                8,
                Message::CheckpointTips(CheckpointTips {
                    region,
                    tips: vec![checkpoint2],
                }),
            )
            .unwrap();
        authority
            .handle(
                &mut server_host,
                0,
                Message::StateDelta(StateDelta {
                    region,
                    epoch: 2,
                    from_tick: 41,
                    to_tick: 42,
                    changes: Vec::new(),
                }),
            )
            .unwrap();
        let state = authority.region_state(region).unwrap();
        assert_eq!(state.epoch(), 2);
        assert_eq!(state.tick(), 42);
        assert_eq!(state.chunk(ChunkPos { x: 0, z: 0 }).unwrap().blob, old_blob);

        // RESUME 对账后本地权威可能按新的 tick 基准发增量；权威丢掉旧区域表，等新检查点重建。
        authority
            .handle(
                &mut server_host,
                9,
                Message::ResumeBegin(ResumeBegin {
                    room_id: RoomId([3; 16]),
                    last_seen_epoch: 2,
                    wal_summary: vec![ResumeRange {
                        region,
                        epoch: 2,
                        from_seq: 1,
                        to_seq: 1,
                    }],
                }),
            )
            .unwrap();
        assert!(authority.region_state(region).is_none());
    }

    #[test]
    fn local_wal_changes_flow_back_to_the_authority() {
        use crate::local::LocalOwner;

        let region = RegionKey { x: 3, z: 4 };
        let mut config = authority_config();
        config.leases = vec![Grant {
            leases: vec![Lease {
                region,
                owner_uuid: peer_id(),
                epoch: 1,
                expires_at: 1000,
                tick_budget_ms: 50,
                subscribers: Vec::new(),
            }],
            subscribe_only: Vec::new(),
            tick_budget_ms: 50,
        }];
        config.subscribe_only = Vec::new();
        let mut authority = AuthorityCore::new(config);
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);

        // 客户端本地：基线检查点在 tick 40，之后本地改了一个区块。
        let old_blob = BlobId([0x11; 32]);
        let base_entries = vec![TreeEntry {
            chunk: ChunkPos { x: 0, z: 0 },
            blob: old_blob,
            state: [1; 32],
        }];
        let tree = Tree {
            region,
            chunks: base_entries.clone(),
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        let checkpoint = Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [0; 32],
            created_ms: 0,
            author: PlayerId([1; 16]),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        let mut wal_host = MockHost::default();
        let mut local = LocalOwner::recover(&mut wal_host, region, 1, 40, &base_entries);
        let new_data: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let new_blob = BlobId(crate::cache::sha256(&new_data));
        assert!(local.set_tick(41));
        local
            .set_chunk(&mut wal_host, ChunkPos { x: 0, z: 0 }, new_blob, [2; 32])
            .unwrap();
        assert_eq!(
            local.resume_ranges(),
            vec![ResumeRange {
                region,
                epoch: 1,
                from_seq: 1,
                to_seq: 1
            }]
        );
        peer_host.seed_cache(tree_id, tree_bytes);
        peer_host.seed_cache(new_blob, new_data);

        // 1) 发检查点 tip：权威拉 tree，建 tick 40 的基线。
        assert!(peer.send_checkpoint_tips(&mut peer_host, region, vec![checkpoint]));
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert!(authority.checkpoints().tree_entries(tree_id).is_some());

        // 2) RESUME：本地 WAL 摘要被接受。
        assert!(peer.resume(&mut peer_host, 0, local.resume_ranges()));
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(
            peer.resume_verdict().unwrap().decision,
            ResumeDecision::Accept
        );
        assert_eq!(authority.resumed_seq(region, 1), Some(1));

        // 3) 把本地增量发回权威：合并，并把新快照 blob 拉回权威存储。
        let delta = local.next_delta().unwrap();
        assert_eq!(delta.from_tick, 40);
        assert_eq!(delta.to_tick, 41);
        assert!(peer.send_state_delta(&mut peer_host, delta));
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        let state = authority.region_state(region).unwrap();
        assert_eq!(state.tick(), 41);
        assert_eq!(
            state.chunk(ChunkPos { x: 0, z: 0 }).unwrap().blob,
            new_blob
        );
        assert!(authority.stored_blob(new_blob).is_some());
        assert_eq!(peer.state(), PeerState::Ready);
    }

    #[test]
    fn state_delta_and_tick_actions_require_the_owner() {
        let region = RegionKey { x: 0, z: 0 };
        let other = PlayerId([9; 16]);
        let mut config = authority_config();
        config.leases = vec![Grant {
            leases: vec![Lease {
                region,
                owner_uuid: other,
                epoch: 1,
                expires_at: 1000,
                tick_budget_ms: 50,
                subscribers: Vec::new(),
            }],
            subscribe_only: Vec::new(),
            tick_budget_ms: 50,
        }];
        config.subscribe_only = Vec::new();
        let mut authority = AuthorityCore::new(config);
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);
        // 这条连接收到了租约，但 owner 是别的玩家。
        assert_eq!(peer.grant().unwrap().leases[0].owner_uuid, other);

        let ask = |authority: &mut AuthorityCore,
                   host: &mut MockHost,
                   epoch: u64,
                   seq: u64|
         -> bool {
            authority
                .handle(
                    host,
                    9,
                    Message::TickRequest(TickRequest {
                        region,
                        epoch,
                        seq,
                        tick: 40 + seq,
                        action: vec![1],
                    }),
                )
                .unwrap();
            match host.take_sent().pop() {
                Some((_, 9, Message::TickAck(ack))) => ack.accepted,
                sent => panic!("expected TickAck with corr 9, got {sent:?}"),
            }
        };
        assert!(!ask(&mut authority, &mut server_host, 1, 1));
        assert!(authority.tick_actions().is_empty());

        let delta = |epoch: u64| StateDelta {
            region,
            epoch,
            from_tick: 40,
            to_tick: 41,
            changes: Vec::new(),
        };
        authority
            .handle(&mut server_host, 0, Message::StateDelta(delta(1)))
            .unwrap();
        assert!(authority.region_state(region).is_none());

        let range = |epoch: u64| ResumeRange {
            region,
            epoch,
            from_seq: 1,
            to_seq: 1,
        };
        assert_eq!(
            resume(&mut authority, vec![range(1)]),
            ResumeDecision::Reject {
                rollback_to_tick: 0
            }
        );

        // 撤回后没有有效租约：新 epoch 的 tick 与增量都不受理。
        assert_eq!(authority.revoke(&mut server_host, region), Some(2));
        assert!(!ask(&mut authority, &mut server_host, 2, 1));
        authority
            .handle(&mut server_host, 0, Message::StateDelta(delta(2)))
            .unwrap();
        assert!(authority.region_state(region).is_none());
        // 对账记录仍按最后发出的 epoch 受理，但没有有效租约时合并不生效。
        assert_eq!(resume(&mut authority, vec![range(2)]), ResumeDecision::Accept);
        assert_eq!(authority.resumed_seq(region, 2), Some(1));
    }

    #[test]
    fn snapshot_restores_leases_resume_and_tick_state() {
        let region = RegionKey { x: 0, z: 0 };
        let (mut authority, _peer) = ready_authority();
        let mut host = MockHost::default();
        assert_eq!(
            resume(
                &mut authority,
                vec![ResumeRange {
                    region,
                    epoch: 1,
                    from_seq: 1,
                    to_seq: 3,
                }]
            ),
            ResumeDecision::Accept
        );
        authority
            .handle(
                &mut host,
                9,
                Message::TickRequest(TickRequest {
                    region,
                    epoch: 1,
                    seq: 1,
                    tick: 50,
                    action: vec![1],
                }),
            )
            .unwrap();
        assert!(matches!(
            host.take_sent().pop(),
            Some((_, 9, Message::TickAck(TickAck { accepted: true, .. })))
        ));
        assert_eq!(authority.tick_actions().len(), 1);

        let bytes = authority.snapshot();
        let mut restored = AuthorityCore::restore(authority_config(), &bytes).unwrap();
        assert_eq!(restored.state(), AuthorityState::Idle);
        assert_eq!(restored.resumed_seq(region, 1), Some(3));
        assert_eq!(restored.tick_next_seq(region, 1), Some(2));
        assert_eq!(restored.tick_actions().len(), 1);
        assert_eq!(restored.tick_actions()[0].action, vec![1]);
        let lease = restored.active_lease(region).expect("lease survives restart");
        assert_eq!(lease.owner_uuid, peer_id());
        assert_eq!(lease.epoch, 1);
        // 同样的状态编出同样的字节，宿主可以直接比较快照决定要不要落盘。
        assert_eq!(restored.snapshot(), bytes);

        // 重连：新客户端重新握手拿到原租约，序号接着走。
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut restored, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);
        let grant = peer.grant().unwrap();
        assert_eq!(grant.leases.len(), 1);
        assert_eq!(grant.leases[0].region, region);
        assert_eq!(grant.leases[0].epoch, 1);

        assert_eq!(
            resume(
                &mut restored,
                vec![ResumeRange {
                    region,
                    epoch: 1,
                    from_seq: 4,
                    to_seq: 5,
                }]
            ),
            ResumeDecision::Accept
        );
        restored
            .handle(
                &mut server_host,
                9,
                Message::TickRequest(TickRequest {
                    region,
                    epoch: 1,
                    seq: 2,
                    tick: 51,
                    action: vec![2],
                }),
            )
            .unwrap();
        assert!(matches!(
            server_host.take_sent().pop(),
            Some((_, 9, Message::TickAck(TickAck { accepted: true, .. })))
        ));
        assert_eq!(restored.tick_actions().len(), 2);
    }

    #[test]
    fn snapshot_restores_the_remaining_grant_queue() {
        let near = RegionKey { x: 0, z: 0 };
        let far = RegionKey { x: 1, z: 1 };
        let lease = |region: RegionKey| Lease {
            region,
            owner_uuid: peer_id(),
            epoch: 1,
            expires_at: 1000,
            tick_budget_ms: 50,
            subscribers: Vec::new(),
        };
        let mut config = authority_config();
        config.leases = vec![
            Grant {
                leases: vec![lease(near)],
                subscribe_only: Vec::new(),
                tick_budget_ms: 50,
            },
            Grant {
                leases: vec![lease(far)],
                subscribe_only: Vec::new(),
                tick_budget_ms: 50,
            },
        ];
        config.subscribe_only = Vec::new();
        let mut authority = AuthorityCore::new(config.clone());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        // 第一次握手拿走队列末尾的 far；过期后有效租约清空，已发出的 epoch 仍保留。
        assert_eq!(peer.grant().unwrap().leases[0].region, far);
        assert_eq!(authority.expire_leases(1_000_000), 1);
        let bytes = authority.snapshot();

        let mut restored = AuthorityCore::restore(config, &bytes).unwrap();
        assert!(restored.active_lease(far).is_none());
        // 新客户端握手拿剩下的近处租约，far 不会被重新发出。
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut restored, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);
        let grant = peer.grant().unwrap();
        assert_eq!(grant.leases.len(), 1);
        assert_eq!(grant.leases[0].region, near);
        assert!(restored.active_lease(far).is_none());
        // 已发出的 epoch 跟着快照回来了：重连对账仍认得 far。
        assert_eq!(
            resume(
                &mut restored,
                vec![ResumeRange {
                    region: far,
                    epoch: 1,
                    from_seq: 1,
                    to_seq: 1,
                }]
            ),
            ResumeDecision::Accept
        );
        assert_eq!(restored.resumed_seq(far, 1), Some(1));
    }

    #[test]
    fn snapshot_restores_the_latest_tip_and_its_tree() {
        let region = RegionKey { x: 3, z: 4 };
        let entries = vec![TreeEntry {
            chunk: ChunkPos { x: 0, z: 0 },
            blob: BlobId([0x11; 32]),
            state: [1; 32],
        }];
        let tree = Tree {
            region,
            chunks: entries.clone(),
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        let mut authority = AuthorityCore::new(authority_config());
        authority.checkpoints.ingest_blob(tree_id, &tree_bytes, None);
        let older = Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [4; 32],
            created_ms: 0,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        let newer = Checkpoint {
            region,
            epoch: 1,
            tick: 640,
            parents: vec![older.id().unwrap()],
            tree: tree_id,
            state_hash: [5; 32],
            created_ms: 1,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        authority
            .checkpoints
            .insert_tips(region, &[older.clone(), newer.clone()]);
        let newer_id = newer.id().unwrap();
        assert_eq!(authority.checkpoints.tips(), vec![newer_id]);

        let bytes = authority.snapshot();
        assert_eq!(bytes, authority.snapshot());
        let restored = AuthorityCore::restore(authority_config(), &bytes).unwrap();
        assert_eq!(restored.checkpoints().tips(), vec![newer_id]);
        assert_eq!(
            restored.checkpoints().checkpoint(newer_id).unwrap().tick,
            640
        );
        assert_eq!(
            restored.checkpoints().state_at(region, 1, 640),
            Some(entries.as_slice())
        );
        // 只留最新 tip，更早的检查点不进快照。
        assert!(restored
            .checkpoints()
            .checkpoint(older.id().unwrap())
            .is_none());
    }

    #[test]
    fn referenced_content_lists_tip_trees_and_their_chunk_snapshots() {
        let region = RegionKey { x: 0, z: 0 };
        let chunk_data = b"chunk-snapshot".to_vec();
        let chunk_blob = BlobId(crate::cache::sha256(&chunk_data));
        let tree = Tree {
            region,
            chunks: vec![TreeEntry {
                chunk: ChunkPos { x: 0, z: 0 },
                blob: chunk_blob,
                state: [1; 32],
            }],
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        let checkpoint = Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [5; 32],
            created_ms: 0,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        let mut authority = AuthorityCore::new(authority_config());
        authority.checkpoints.insert_tips(region, &[checkpoint]);
        // tree 条目还没入图时只能列出 tree 本身。
        assert_eq!(authority.referenced_content(), vec![tree_id]);
        authority.checkpoints.ingest_blob(tree_id, &tree_bytes, None);
        let mut expected = vec![tree_id, chunk_blob];
        expected.sort_by_key(|blob| blob.0);
        assert_eq!(authority.referenced_content(), expected);
    }

    #[test]
    fn retaining_checkpoints_drops_an_old_epoch_tip_and_its_content() {
        let region = RegionKey { x: 0, z: 0 };
        let build = |epoch: u64, tick: u64, salt: u8| {
            let chunk_data = format!("chunk-{salt}").into_bytes();
            let chunk_blob = BlobId(crate::cache::sha256(&chunk_data));
            let tree = Tree {
                region,
                chunks: vec![TreeEntry {
                    chunk: ChunkPos { x: 0, z: 0 },
                    blob: chunk_blob,
                    state: [salt; 32],
                }],
            };
            let tree_bytes = tree.to_bytes().unwrap();
            let tree_id = tree.id().unwrap();
            let checkpoint = Checkpoint {
                region,
                epoch,
                tick,
                parents: Vec::new(),
                tree: tree_id,
                state_hash: [salt; 32],
                created_ms: 0,
                author: peer_id(),
                author_pubkey: [0; 32],
                sig: Signature([0; 64]),
            };
            (checkpoint, tree_bytes, tree_id, chunk_blob)
        };
        let (old, old_tree_bytes, old_tree, old_chunk) = build(1, 40, 1);
        let (new, new_tree_bytes, new_tree, new_chunk) = build(2, 100, 2);
        let mut authority = AuthorityCore::new(authority_config());
        authority.checkpoints.insert_tips(region, &[old.clone()]);
        authority
            .checkpoints
            .ingest_blob(old_tree, &old_tree_bytes, None);
        authority.checkpoints.insert_tips(region, &[new.clone()]);
        authority
            .checkpoints
            .ingest_blob(new_tree, &new_tree_bytes, None);
        let before = authority.referenced_content();
        assert!(before.contains(&old_tree) && before.contains(&old_chunk));

        let pruned = authority.retain_checkpoints(&RetentionPolicy::default());

        assert_eq!(pruned.checkpoints, vec![old.id().unwrap()]);
        assert_eq!(pruned.trees, vec![old_tree]);
        assert_eq!(authority.checkpoints().tips(), vec![new.id().unwrap()]);
        let mut expected = vec![new_tree, new_chunk];
        expected.sort_by_key(|blob| blob.0);
        assert_eq!(authority.referenced_content(), expected);
        assert!(!authority.referenced_content().contains(&old_tree));
        assert!(!authority.referenced_content().contains(&old_chunk));
        let missing = authority.missing_content();
        assert!(!missing.contains(&old_tree));
        assert!(!missing.contains(&old_chunk));
    }

    #[test]
    fn checkpoint_tips_take_objects_from_the_host_cache_before_pulling() {
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        let _ = server_host.take_sent();

        let region = RegionKey { x: 1, z: 2 };
        let chunk_data = b"cached-chunk".to_vec();
        let chunk_blob = BlobId(crate::cache::sha256(&chunk_data));
        let tree = Tree {
            region,
            chunks: vec![TreeEntry {
                chunk: ChunkPos { x: 0, z: 0 },
                blob: chunk_blob,
                state: [0; 32],
            }],
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        server_host.seed_cache(tree_id, tree_bytes);
        server_host.seed_cache(chunk_blob, chunk_data);
        let checkpoint = Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [0; 32],
            created_ms: 1_900_000_000_000,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };

        authority
            .handle(
                &mut server_host,
                0,
                Message::CheckpointTips(CheckpointTips {
                    region,
                    tips: vec![checkpoint],
                }),
            )
            .unwrap();

        assert_eq!(
            authority.checkpoints().tree_entries(tree_id).map(<[_]>::len),
            Some(1)
        );
        assert!(authority.stored_blob(chunk_blob).is_some());
        assert!(authority.missing_content().is_empty());
        assert!(!server_host
            .sent()
            .iter()
            .any(|(_, _, message)| matches!(message, Message::BlobReq(_))));
    }

    #[test]
    fn ingesting_a_stored_tree_restores_its_entries() {
        let region = RegionKey { x: 0, z: 0 };
        let chunk_data = b"chunk-snapshot".to_vec();
        let chunk_blob = BlobId(crate::cache::sha256(&chunk_data));
        let tree = Tree {
            region,
            chunks: vec![TreeEntry {
                chunk: ChunkPos { x: 0, z: 0 },
                blob: chunk_blob,
                state: [1; 32],
            }],
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        let checkpoint = Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [5; 32],
            created_ms: 0,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        let mut authority = AuthorityCore::new(authority_config());
        authority.checkpoints.insert_tips(region, &[checkpoint]);
        assert_eq!(authority.missing_content(), vec![tree_id]);
        assert!(authority.store_blob(tree_id, tree_bytes));
        // 只有 tree 字节、没有 tree 条目时，tip 引用的区块快照看不出来。
        assert!(authority.missing_content().is_empty());
        assert!(authority.ingest_stored(tree_id));
        assert!(authority.checkpoints().tree_entries(tree_id).is_some());
        assert_eq!(authority.missing_content(), vec![chunk_blob]);
        assert!(!authority.ingest_stored(BlobId([0x77; 32])));
    }

    #[test]
    fn delta_after_an_idle_checkpoint_advances_the_region_table_from_the_tree() {
        let region = RegionKey { x: 0, z: 0 };
        let (mut authority, _peer) = ready_authority();
        let chunk_data = b"chunk-snapshot".to_vec();
        let chunk_blob = BlobId(crate::cache::sha256(&chunk_data));
        let tree = Tree {
            region,
            chunks: vec![TreeEntry {
                chunk: ChunkPos { x: 0, z: 0 },
                blob: chunk_blob,
                state: [1; 32],
            }],
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        authority.checkpoints.ingest_blob(tree_id, &tree_bytes, None);
        let mut host = MockHost::default();
        for (tick, hash) in [(40u64, 5u8), (50, 6)] {
            let checkpoint = Checkpoint {
                region,
                epoch: 1,
                tick,
                parents: Vec::new(),
                tree: tree_id,
                state_hash: [hash; 32],
                created_ms: 0,
                author: peer_id(),
                author_pubkey: [0; 32],
                sig: Signature([0; 64]),
            };
            authority.checkpoints.insert_tips(region, &[checkpoint]);
        }

        // 先合到 tick 41，区域表停在 41。
        authority
            .handle(
                &mut host,
                0,
                Message::StateDelta(StateDelta {
                    region,
                    epoch: 1,
                    from_tick: 40,
                    to_tick: 41,
                    changes: Vec::new(),
                }),
            )
            .unwrap();
        assert_eq!(authority.region_state(region).unwrap().tick(), 41);

        // 中间空转的 tick 不发增量；下一条增量从检查点 tick 50 开始。
        authority
            .handle(
                &mut host,
                0,
                Message::StateDelta(StateDelta {
                    region,
                    epoch: 1,
                    from_tick: 50,
                    to_tick: 51,
                    changes: vec![TreeEntry {
                        chunk: ChunkPos { x: 1, z: 0 },
                        blob: chunk_blob,
                        state: [2; 32],
                    }],
                }),
            )
            .unwrap();
        let state = authority.region_state(region).unwrap();
        assert_eq!(state.tick(), 51);
        assert_eq!(state.chunk(ChunkPos { x: 0, z: 0 }).unwrap().blob, chunk_blob);
        assert_eq!(state.chunk(ChunkPos { x: 1, z: 0 }).unwrap().state, [2; 32]);
    }

    #[test]
    fn missing_content_lists_tip_content_from_every_epoch() {
        let region = RegionKey { x: 0, z: 0 };
        let mut authority = AuthorityCore::new(authority_config());
        let chunk_a = b"chunk-a".to_vec();
        let chunk_b = b"chunk-b".to_vec();
        let blob_a = BlobId(crate::cache::sha256(&chunk_a));
        let blob_b = BlobId(crate::cache::sha256(&chunk_b));
        let tree_a = Tree {
            region,
            chunks: vec![TreeEntry {
                chunk: ChunkPos { x: 0, z: 0 },
                blob: blob_a,
                state: [1; 32],
            }],
        };
        let tree_b = Tree {
            region,
            chunks: vec![TreeEntry {
                chunk: ChunkPos { x: 1, z: 0 },
                blob: blob_b,
                state: [2; 32],
            }],
        };
        let tree_a_bytes = tree_a.to_bytes().unwrap();
        let tree_b_bytes = tree_b.to_bytes().unwrap();
        let tree_a_id = tree_a.id().unwrap();
        let tree_b_id = tree_b.id().unwrap();
        let checkpoint_a = Checkpoint {
            region,
            epoch: 1,
            tick: 10,
            parents: Vec::new(),
            tree: tree_a_id,
            state_hash: [3; 32],
            created_ms: 0,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        let checkpoint_b = Checkpoint {
            region,
            epoch: 2,
            tick: 20,
            parents: Vec::new(),
            tree: tree_b_id,
            state_hash: [4; 32],
            created_ms: 0,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        authority
            .checkpoints
            .insert_tips(region, &[checkpoint_a, checkpoint_b]);
        let mut expected = vec![tree_a_id, tree_b_id];
        expected.sort_by_key(|blob| blob.0);
        assert_eq!(authority.missing_content(), expected);

        // 两个 epoch 的 tip 都列出；tree 到了以后列它引用的区块快照。
        authority.checkpoints.ingest_blob(tree_b_id, &tree_b_bytes, None);
        assert!(authority.store_blob(tree_b_id, tree_b_bytes));
        let mut expected = vec![tree_a_id, blob_b];
        expected.sort_by_key(|blob| blob.0);
        assert_eq!(authority.missing_content(), expected);
        authority.checkpoints.ingest_blob(tree_a_id, &tree_a_bytes, None);
        assert!(authority.store_blob(tree_a_id, tree_a_bytes));
        let mut expected = vec![blob_a, blob_b];
        expected.sort_by_key(|blob| blob.0);
        assert_eq!(authority.missing_content(), expected);
        assert!(authority.store_blob(blob_a, chunk_a));
        assert!(authority.store_blob(blob_b, chunk_b));
        assert!(authority.missing_content().is_empty());
    }

    #[test]
    fn known_missing_reports_unreported_regions_and_tip_content() {
        let region = RegionKey { x: 0, z: 0 };
        let (mut authority, _peer) = ready_authority();
        let mut host = MockHost::default();
        assert_eq!(authority.active_lease(region).map(|lease| lease.epoch), Some(1));

        // 有租约，但没有区域表也没有摘要：两样都缺。
        let report = authority.known_missing();
        assert_eq!(report.regions.len(), 1);
        assert_eq!(report.regions[0].region, region);
        assert_eq!(report.regions[0].epoch, 1);
        assert_eq!(report.regions[0].merged_tick, None);
        assert_eq!(report.regions[0].reported_tick, None);
        assert!(report.regions[0].blobs.is_empty());
        assert!(report.pulls.is_empty());

        // tip 的 tree 不在本机时列为缺失。
        let chunk_data = b"chunk-snapshot".to_vec();
        let chunk_blob = BlobId(crate::cache::sha256(&chunk_data));
        let tree = Tree {
            region,
            chunks: vec![TreeEntry {
                chunk: ChunkPos { x: 0, z: 0 },
                blob: chunk_blob,
                state: [1; 32],
            }],
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        let checkpoint = Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [5; 32],
            created_ms: 0,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        authority.checkpoints.insert_tips(region, &[checkpoint]);
        assert_eq!(authority.known_missing().regions[0].blobs, vec![tree_id]);

        // tree 入库后，缺的是它引用的区块快照。
        authority.checkpoints.ingest_blob(tree_id, &tree_bytes, None);
        assert!(authority.store_blob(tree_id, tree_bytes));
        assert_eq!(
            authority.known_missing().regions[0].blobs,
            vec![chunk_blob]
        );

        // 合并到 tick 41，又收到房主 tick 50 的摘要；区块快照还没到。
        authority
            .handle(
                &mut host,
                0,
                Message::StateDelta(StateDelta {
                    region,
                    epoch: 1,
                    from_tick: 40,
                    to_tick: 41,
                    changes: Vec::new(),
                }),
            )
            .unwrap();
        authority
            .handle(
                &mut host,
                1,
                signed_digest(TickDigest {
                    region,
                    epoch: 1,
                    tick: 50,
                    state_hash: [7; 32],
                    counts: DigestCounts {
                        blocks_changed: 0,
                        entities: 0,
                        fluid_ticks: 0,
                        block_ticks: 0,
                    },
                    sig: Signature([0; 64]),
                }),
            )
            .unwrap();
        let report = authority.known_missing();
        assert_eq!(report.regions[0].merged_tick, Some(41));
        assert_eq!(report.regions[0].reported_tick, Some(50));
        assert_eq!(report.regions[0].blobs, vec![chunk_blob]);

        // 区块快照入库后该区域不再缺内容。
        assert!(authority.store_blob(chunk_blob, chunk_data));
        let report = authority.known_missing();
        assert!(report.regions[0].blobs.is_empty());
        assert_eq!(report.regions[0].merged_tick, Some(41));
        assert_eq!(report.regions[0].reported_tick, Some(50));
    }

    #[test]
    fn request_blobs_skips_stored_and_inflight_blobs() {
        let mut authority = AuthorityCore::new(authority_config());
        let mut host = MockHost::default();
        let data = b"payload".to_vec();
        let stored = BlobId(crate::cache::sha256(&data));
        assert!(authority.store_blob(stored, data));
        let first = BlobId([0x21; 32]);
        let second = BlobId([0x22; 32]);

        assert_eq!(
            authority.request_blobs(&mut host, &[stored, first, first, second]),
            2
        );
        let sent = host.take_sent();
        let requested: Vec<BlobId> = sent
            .iter()
            .filter_map(|(_, _, message)| match message {
                Message::BlobReq(request) => Some(request.blob),
                _ => None,
            })
            .collect();
        assert_eq!(requested, vec![first, second]);
        let report = authority.known_missing();
        assert_eq!(report.pulls, vec![first, second]);

        // 已经在拉的对象不再发请求。
        assert_eq!(authority.request_blobs(&mut host, &[first, second]), 0);
        assert!(host.take_sent().is_empty());
    }

    #[test]
    fn authority_retries_missing_tip_content_on_a_later_asset_report() {
        let region = RegionKey { x: 0, z: 0 };
        let (mut authority, _peer) = ready_authority();
        let chunk_data = b"chunk-snapshot".to_vec();
        let chunk_blob = BlobId(crate::cache::sha256(&chunk_data));
        let tree = Tree {
            region,
            chunks: vec![TreeEntry {
                chunk: ChunkPos { x: 0, z: 0 },
                blob: chunk_blob,
                state: [1; 32],
            }],
        };
        let tree_id = tree.id().unwrap();
        let checkpoint = Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [5; 32],
            created_ms: 0,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        authority.checkpoints.insert_tips(region, &[checkpoint]);

        let mut host = MockHost::default();
        let report = || AssetReport {
            applied: true,
            assets: Vec::new(),
            detail: String::new(),
        };
        authority
            .handle(&mut host, 0, Message::AssetReport(report()))
            .unwrap();
        let sent = host.take_sent();
        let (corr, blob) = sent
            .iter()
            .find_map(|(_, corr, message)| match message {
                Message::BlobReq(request) => Some((*corr, request.blob)),
                _ => None,
            })
            .expect("第一次资源包回报后应请求缺失的 tree");
        assert_eq!(blob, tree_id);

        // 对端给不出这个对象：回空片，权威放弃这次拉取。
        authority
            .handle(
                &mut host,
                corr,
                Message::BlobChunk(BlobChunk {
                    blob: tree_id,
                    offset: 0,
                    data: Vec::new(),
                    last: true,
                }),
            )
            .unwrap();
        assert!(host.take_sent().is_empty());

        // 下一次资源包回报（重连或换了对端）再试一次。
        authority
            .handle(&mut host, 0, Message::AssetReport(report()))
            .unwrap();
        assert!(host.take_sent().iter().any(|(_, _, message)| matches!(
            message,
            Message::BlobReq(request) if request.blob == tree_id
        )));
    }

    #[test]
    fn restored_authority_refills_content_from_the_reconnecting_owner() {
        let region = RegionKey { x: 0, z: 0 };
        let mut original = AuthorityCore::new(authority_config());
        let chunk_data = b"chunk-snapshot".to_vec();
        let chunk_blob = BlobId(crate::cache::sha256(&chunk_data));
        let entries = vec![TreeEntry {
            chunk: ChunkPos { x: 0, z: 0 },
            blob: chunk_blob,
            state: [1; 32],
        }];
        let tree = Tree {
            region,
            chunks: entries.clone(),
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        // tree 条目进图，但不存 blob 字节，模拟恢复后只有检查点图与会话快照的权威。
        original.checkpoints.ingest_blob(tree_id, &tree_bytes, None);
        let checkpoint = Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [5; 32],
            created_ms: 0,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        original.checkpoints.insert_tips(region, &[checkpoint]);
        let bytes = original.snapshot();
        let mut authority = AuthorityCore::restore(authority_config(), &bytes).unwrap();

        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut client_host = MockHost::default();
        let mut server_host = MockHost::default();
        client_host.seed_cache(tree_id, tree_bytes);
        client_host.seed_cache(chunk_blob, chunk_data);
        peer.preload(&mut client_host);
        peer.start(&mut client_host);
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);
        assert!(authority.stored_blob(tree_id).is_none());

        // 资源包回报时客户端已经 Ready，权威把缺的 tree 与区块快照拉回来。
        assert!(peer.report_assets(&mut client_host, true, String::new()));
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert!(authority.stored_blob(tree_id).is_some());
        assert!(authority.stored_blob(chunk_blob).is_some());
        assert_eq!(
            authority.checkpoints().tree_entries(tree_id),
            Some(entries.as_slice())
        );
    }

    #[test]
    fn restore_rejects_unknown_or_broken_snapshots() {
        assert!(matches!(
            AuthorityCore::restore(authority_config(), &[]),
            Err(AuthoritySnapshotError::Decode)
        ));
        let (authority, _peer) = ready_authority();
        let mut bytes = authority.snapshot();
        let mut short = bytes.clone();
        short.pop();
        assert!(matches!(
            AuthorityCore::restore(authority_config(), &short),
            Err(AuthoritySnapshotError::Decode)
        ));
        bytes[0] = 9;
        assert_eq!(
            AuthorityCore::restore(authority_config(), &bytes).err(),
            Some(AuthoritySnapshotError::Version(9))
        );
    }

    #[test]
    fn authority_publishes_a_checkpoint_from_merged_state() {
        let region = RegionKey { x: 3, z: 4 };
        let mut config = authority_config();
        config.leases = vec![Grant {
            leases: vec![Lease {
                region,
                owner_uuid: peer_id(),
                epoch: 1,
                expires_at: 1000,
                tick_budget_ms: 50,
                subscribers: Vec::new(),
            }],
            subscribe_only: Vec::new(),
            tick_budget_ms: 50,
        }];
        config.subscribe_only = Vec::new();
        let mut authority = AuthorityCore::new(config);
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);

        let data = |seed: u32| -> Vec<u8> {
            (0..4096u32)
                .map(|i| {
                    let mut z = u64::from(i + seed).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                    (z ^ (z >> 27)) as u8
                })
                .collect()
        };
        // 检查点基线的区块快照也在加入方缓存里，权威拉 tree 后会连它一起拉。
        let old_data = data(0);
        let old_blob = BlobId(crate::cache::sha256(&old_data));
        let base_entries = vec![TreeEntry {
            chunk: ChunkPos { x: 0, z: 0 },
            blob: old_blob,
            state: [1; 32],
        }];
        let tree = Tree {
            region,
            chunks: base_entries.clone(),
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        let base = Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [0; 32],
            created_ms: 0,
            author: PlayerId([1; 16]),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        let base_id = base.id().unwrap();
        peer_host.seed_cache(tree_id, tree_bytes);
        peer_host.seed_cache(old_blob, old_data);
        authority
            .handle(
                &mut server_host,
                7,
                Message::CheckpointTips(CheckpointTips {
                    region,
                    tips: vec![base],
                }),
            )
            .unwrap();
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert!(authority.stored_blob(old_blob).is_some());
        assert!(authority.region_state(region).is_none());

        // 改一个区块，增量合并到 tick 41。
        let new_data = data(1);
        let new_blob = BlobId(crate::cache::sha256(&new_data));
        peer_host.seed_cache(new_blob, new_data);
        authority
            .handle(
                &mut server_host,
                0,
                Message::StateDelta(StateDelta {
                    region,
                    epoch: 1,
                    from_tick: 40,
                    to_tick: 41,
                    changes: vec![TreeEntry {
                        chunk: ChunkPos { x: 1, z: 1 },
                        blob: new_blob,
                        state: [2; 32],
                    }],
                }),
            )
            .unwrap();
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(authority.region_state(region).unwrap().tick(), 41);
        assert!(authority.stored_blob(new_blob).is_some());

        let published = authority
            .publish_checkpoint(
                region,
                vec![base_id],
                [7; 32],
                peer_id(),
                [0; 32],
                100,
                Signature([0; 64]),
            )
            .expect("all chunk blobs present");
        assert_eq!(published.region, region);
        assert_eq!(published.epoch, 1);
        assert_eq!(published.tick, 41);
        assert_eq!(published.parents, vec![base_id]);
        assert_eq!(published.state_hash, [7; 32]);
        assert_eq!(published.created_ms, 100);
        assert_eq!(published.author, peer_id());
        let published_id = published.id().unwrap();
        assert_eq!(authority.checkpoints().latest_tick(region), Some(41));
        assert!(authority.checkpoints().tips().contains(&published_id));
        let expected = {
            let state = authority.region_state(region).unwrap();
            let mut chunks: Vec<TreeEntry> = state.chunks().copied().collect();
            chunks.sort_by_key(|entry| (entry.chunk.x, entry.chunk.z));
            chunks
        };
        assert_eq!(
            authority.checkpoints().tree_entries(published.tree),
            Some(expected.as_slice())
        );
        let stored_tree = authority
            .stored_blob(published.tree)
            .expect("tree blob is stored")
            .to_vec();
        assert_eq!(
            Tree::from_bytes(&stored_tree).unwrap(),
            Tree {
                region,
                chunks: expected
            }
        );
        // 没有区域表可发布。
        assert!(
            authority
                .publish_checkpoint(
                    RegionKey { x: 9, z: 9 },
                    Vec::new(),
                    [0; 32],
                    peer_id(),
                    [0; 32],
                    0,
                    Signature([0; 64]),
                )
                .is_none()
        );

        // 区块表引用的 blob 缺一个时发布失败；补拉到了再发布。
        let late_data = data(2);
        let late_blob = BlobId(crate::cache::sha256(&late_data));
        authority
            .handle(
                &mut server_host,
                0,
                Message::StateDelta(StateDelta {
                    region,
                    epoch: 1,
                    from_tick: 41,
                    to_tick: 42,
                    changes: vec![TreeEntry {
                        chunk: ChunkPos { x: 2, z: 2 },
                        blob: late_blob,
                        state: [3; 32],
                    }],
                }),
            )
            .unwrap();
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(authority.region_state(region).unwrap().tick(), 42);
        assert!(authority.stored_blob(late_blob).is_none());
        assert!(
            authority
                .publish_checkpoint(
                    region,
                    vec![published_id],
                    [8; 32],
                    peer_id(),
                    [0; 32],
                    200,
                    Signature([0; 64]),
                )
                .is_none()
        );
        assert_eq!(authority.checkpoints().latest_tick(region), Some(41));

        peer_host.seed_cache(late_blob, late_data);
        assert!(authority.request_blob(&mut server_host, late_blob));
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert!(authority.stored_blob(late_blob).is_some());
        let again = authority
            .publish_checkpoint(
                region,
                vec![published_id],
                [8; 32],
                peer_id(),
                [0; 32],
                200,
                Signature([0; 64]),
            )
            .expect("all blobs present now");
        assert_eq!(again.tick, 42);
        assert_eq!(authority.checkpoints().latest_tick(region), Some(42));
    }

    #[test]
    fn lease_keepalive_renews_near_expiry() {
        let (mut authority, mut peer) = ready_authority();
        let region = RegionKey { x: 0, z: 0 };
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        let before = authority.active_lease(region).unwrap().expires_at;
        assert!(before < authority.lease_ttl_ms() as i64);
        for _ in 0..crate::peer::KEEPALIVE_INTERVAL_TICKS {
            peer.on_tick(&mut peer_host);
        }
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        let after = authority.active_lease(region).unwrap().expires_at;
        assert!(after > before);
        assert_eq!(peer.grant().unwrap().leases[0].expires_at, after);

        // 刚续过：剩余寿命超过一半，再来心跳不回 GRANT。
        let mut quiet = MockHost::default();
        authority
            .handle(
                &mut quiet,
                0,
                Message::LeaseKeepalive(LeaseKeepalive { region, epoch: 1 }),
            )
            .unwrap();
        assert!(quiet.take_sent().is_empty());
        assert_eq!(authority.active_lease(region).unwrap().expires_at, after);

        // epoch 对不上、没有租约的区域都忽略。
        authority
            .handle(
                &mut quiet,
                0,
                Message::LeaseKeepalive(LeaseKeepalive { region, epoch: 99 }),
            )
            .unwrap();
        authority
            .handle(
                &mut quiet,
                0,
                Message::LeaseKeepalive(LeaseKeepalive {
                    region: RegionKey { x: 1, z: 0 },
                    epoch: 1,
                }),
            )
            .unwrap();
        assert!(quiet.take_sent().is_empty());
        assert_eq!(authority.active_lease(region).unwrap().expires_at, after);
    }

    #[test]
    fn authority_sends_checkpoint_tips_to_a_reconnecting_peer() {
        let (mut authority, mut peer1) = ready_authority();
        let region = RegionKey { x: 0, z: 0 };
        let tree = Tree {
            region,
            chunks: Vec::new(),
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        let checkpoint = signed(Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [0; 32],
            created_ms: 0,
            author: PlayerId([1; 16]),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        }, [0x51; 32]);
        let checkpoint_id = checkpoint.id().unwrap();
        let mut host1 = MockHost::default();
        let mut server_host1 = MockHost::default();
        host1.seed_cache(tree_id, tree_bytes);
        assert!(peer1.send_checkpoint_tips(&mut host1, region, vec![checkpoint]));
        relay(&mut host1, &mut server_host1, &mut authority, &mut peer1);
        assert!(authority.checkpoints().tips().contains(&checkpoint_id));
        assert!(authority.stored_blob(tree_id).is_some());

        // 新连接：权威随 GRANT 一起发这条租约区域的 tip，资源包回报前 peer 就能拿到。
        let mut peer2 = PeerCore::new(peer_config(), ContentCache::new());
        let mut host2 = MockHost::default();
        let mut server_host2 = MockHost::default();
        peer2.start(&mut host2);
        relay(&mut host2, &mut server_host2, &mut authority, &mut peer2);
        assert_eq!(peer2.state(), PeerState::Ready);
        assert!(peer2.checkpoints().tips().contains(&checkpoint_id));
        assert_eq!(
            peer2
                .checkpoints()
                .tree_entries(tree_id)
                .map(|entries| entries.len()),
            Some(0)
        );
        // 资源包回报后权威再发一次同样的 tip，图与 tree 都不变。
        assert!(peer2.report_assets(&mut host2, true, String::new()));
        relay(&mut host2, &mut server_host2, &mut authority, &mut peer2);
        assert!(peer2.checkpoints().tips().contains(&checkpoint_id));
        assert_eq!(
            peer2
                .checkpoints()
                .tree_entries(tree_id)
                .map(|entries| entries.len()),
            Some(0)
        );
    }

    #[test]
    fn local_authority_resumes_publishes_and_checkpoints_with_the_confirmed_sequence() {
        let region = RegionKey { x: 0, z: 0 };
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut client_host = MockHost::default();
        let mut server_host = MockHost::default();
        peer.start(&mut client_host);
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);

        // 基线检查点在 tick 40，tree 里一个区块。
        let old_data = vec![0x11u8; 128];
        let old_blob = BlobId(crate::cache::sha256(&old_data));
        assert!(authority.store_blob(old_blob, old_data));
        let base_entries = vec![TreeEntry {
            chunk: ChunkPos { x: 0, z: 0 },
            blob: old_blob,
            state: [1; 32],
        }];
        let tree = Tree {
            region,
            chunks: base_entries.clone(),
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        let base = signed(Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [0; 32],
            created_ms: 0,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        }, [0x51; 32]);
        let base_id = base.id().unwrap();
        client_host.seed_cache(tree_id, tree_bytes);
        assert!(peer.send_checkpoint_tips(&mut client_host, region, vec![base.clone()]));
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert!(authority.checkpoints().tree_entries(tree_id).is_some());

        // 资源包回报后权威把租约区域的 tip 下发，客户端图里也有了这条基线。
        assert!(peer.report_assets(&mut client_host, true, String::new()));
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert!(peer.checkpoints().tips().contains(&base_id));

        // 本机权威接管区域，写三次区块变更。
        let mut local = LocalAuthority::new().with_checkpoint_interval(600);
        assert!(local.attach(&mut client_host, region, 1, 40, &base_entries));
        for (tick, x, seed) in [(41u64, 0i32, 0x21u8), (42, 1, 0x22), (43, 2, 0x23)] {
            local.advance(tick);
            let data = vec![seed; 256];
            let blob = BlobId(crate::cache::sha256(&data));
            client_host.seed_cache(blob, data);
            assert!(local
                .set_chunk(
                    &mut client_host,
                    region,
                    ChunkPos { x, z: 0 },
                    blob,
                    [seed; 32]
                )
                .unwrap());
        }
        assert_eq!(local.owner(region).unwrap().resume_ranges().len(), 1);

        // 第一次 drive 发 RESUME；裁决回来前不发增量。
        let report = local.drive(&mut client_host, &mut peer);
        assert_eq!(report.resumed, Some(region));
        assert_eq!(report.published, 0);
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.resume_verdict().unwrap().decision, ResumeDecision::Accept);
        assert_eq!(peer.acked_seq(region, 1), 3);

        // 第二次 drive 应用裁决并发出增量。
        let report = local.drive(&mut client_host, &mut peer);
        assert_eq!(report.resumed, None);
        assert_eq!(report.outcomes, vec![(region, VerdictOutcome::Kept)]);
        assert_eq!(report.published, 1);
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(authority.region_state(region).unwrap().tick(), 43);
        assert_eq!(local.owner(region).unwrap().published_tick(), 43);

        // 到检查点周期：没有区块变化就不发空增量；按确认序号 3 落检查点并裁剪 WAL。
        local.advance(643);
        let report = local.drive(&mut client_host, &mut peer);
        assert_eq!(report.published, 0);
        assert_eq!(report.checkpoints, 1);
        let owner = local.owner(region).unwrap();
        assert_eq!(owner.wal().len(), 1);
        assert_eq!(
            owner.resume_ranges(),
            vec![ResumeRange {
                region,
                epoch: 1,
                from_seq: 3,
                to_seq: 3
            }]
        );
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        let tips = authority.checkpoints().tips();
        assert_eq!(tips.len(), 1);
        let tip = authority.checkpoints().checkpoint(tips[0]).unwrap();
        assert_eq!(tip.tick, 643);
        assert_eq!(tip.parents, vec![base_id]);
        assert_eq!(authority.checkpoints().latest_tick(region), Some(643));

        // 在线期间的增量不推进确认序号；下一个检查点周期先发确认用 RESUME，等裁决回来再落检查点。
        for (tick, x, seed) in [(644u64, 3i32, 0x31u8), (645, 4, 0x32)] {
            local.advance(tick);
            let data = vec![seed; 256];
            let blob = BlobId(crate::cache::sha256(&data));
            client_host.seed_cache(blob, data);
            assert!(local
                .set_chunk(
                    &mut client_host,
                    region,
                    ChunkPos { x, z: 0 },
                    blob,
                    [seed; 32]
                )
                .unwrap());
        }
        assert_eq!(peer.acked_seq(region, 1), 3);
        local.advance(1243);
        let report = local.drive(&mut client_host, &mut peer);
        assert_eq!(report.published, 1);
        assert_eq!(report.resumed, Some(region));
        assert_eq!(report.checkpoints, 0);
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.acked_seq(region, 1), 5);
        let report = local.drive(&mut client_host, &mut peer);
        assert_eq!(report.resumed, None);
        assert_eq!(report.checkpoints, 1);
        let owner = local.owner(region).unwrap();
        assert_eq!(owner.wal().len(), 1);
        assert_eq!(
            owner.resume_ranges(),
            vec![ResumeRange {
                region,
                epoch: 1,
                from_seq: 5,
                to_seq: 5
            }]
        );
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(authority.checkpoints().latest_tick(region), Some(1243));

        // 租约撤回后本机权威停掉该区域。
        assert!(authority.revoke(&mut server_host, region).is_some());
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        let report = local.drive(&mut client_host, &mut peer);
        assert_eq!(report.detached, vec![region]);
        assert!(local.is_empty());
    }

    #[test]
    fn local_checkpoints_chain_in_the_peer_graph() {
        let region = RegionKey { x: 0, z: 0 };
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut client_host = MockHost::default();
        let mut server_host = MockHost::default();
        peer.start(&mut client_host);
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);

        // 权威先下发一条基线，客户端图里有它。
        let base_data = vec![0x41u8; 64];
        let base_blob = BlobId(crate::cache::sha256(&base_data));
        assert!(authority.store_blob(base_blob, base_data));
        let base_entries = vec![TreeEntry {
            chunk: ChunkPos { x: 0, z: 0 },
            blob: base_blob,
            state: [1; 32],
        }];
        let tree = Tree {
            region,
            chunks: base_entries.clone(),
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        let base = signed(Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [0; 32],
            created_ms: 0,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        }, [0x51; 32]);
        let base_id = base.id().unwrap();
        client_host.seed_cache(tree_id, tree_bytes);
        assert!(peer.send_checkpoint_tips(&mut client_host, region, vec![base.clone()]));
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert!(peer.report_assets(&mut client_host, true, String::new()));
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.checkpoints().tips(), vec![base_id]);

        // 本机权威落两个检查点：后一个的父是前一个，本机图的 tip 只剩最后一个。
        let mut local = LocalAuthority::new().with_checkpoint_interval(600);
        assert!(local.attach(&mut client_host, region, 1, 40, &base_entries));
        let mut previous = base_id;
        for (tick, seed) in [(41u64, 0x51u8), (42, 0x52)] {
            local.advance(tick);
            let data = vec![seed; 128];
            let blob = BlobId(crate::cache::sha256(&data));
            client_host.seed_cache(blob, data);
            assert!(local
                .set_chunk(
                    &mut client_host,
                    region,
                    ChunkPos {
                        x: seed as i32,
                        z: 0
                    },
                    blob,
                    [seed; 32]
                )
                .unwrap());
            assert!(local.checkpoint_now(&mut client_host, &mut peer, region));
            let tips = peer.checkpoints().tips();
            assert_eq!(tips.len(), 1);
            let created = peer.checkpoints().checkpoint(tips[0]).unwrap();
            assert_eq!(created.parents, vec![previous]);
            assert!(peer.checkpoints().tree_entries(created.tree).is_some());
            previous = tips[0];
            relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        }
        let marks = peer.checkpoints().marks(region, 1);
        assert!(marks.iter().any(|mark| mark.tick == 41));
        assert!(marks.iter().any(|mark| mark.tick == 42));
        assert_eq!(authority.checkpoints().tips(), vec![previous]);
    }

    #[test]
    fn an_expiring_ticket_is_renewed_with_the_same_session_key() {
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut client_host = MockHost::default();
        let mut server_host = MockHost::default();
        peer.start(&mut client_host);
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);
        let old = peer.ticket().unwrap().clone();
        let authority_pubkey = peer.authority_pubkey().unwrap();
        let ttl = TICKET_TTL_MS as i64;

        // 把两台时钟拨到票据只剩一半的时刻，再走到下一个摘要/心跳点。
        let now = old.expires_at - ttl / 2;
        client_host.set_clock(now as u64);
        server_host.set_clock(now as u64);
        let _ = client_host.take_sent();
        for _ in 0..40 {
            peer.on_tick(&mut client_host);
        }
        assert!(client_host
            .sent()
            .iter()
            .any(|(_, _, message)| matches!(message, Message::TicketRequest(_))));
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);

        let renewed = peer.ticket().unwrap().clone();
        assert!(renewed.expires_at > old.expires_at);
        assert_eq!(renewed.session_pubkey, old.session_pubkey);
        assert!(crate::ticket::verify_ticket(&authority_pubkey, &renewed));

        // 续上之后四分之一有效期内不再请求。
        let _ = client_host.take_sent();
        for _ in 0..40 {
            peer.on_tick(&mut client_host);
        }
        assert!(!client_host
            .sent()
            .iter()
            .any(|(_, _, message)| matches!(message, Message::TicketRequest(_))));

        // 别的密钥签的续期票据不换掉现有票据。
        let wrong = crate::ticket::SessionKeys::from_seed([0x77; 32]);
        let mut forged = renewed.clone();
        forged.expires_at += 10_000;
        crate::ticket::sign_ticket(&wrong, &mut forged);
        peer.handle(
            &mut client_host,
            0,
            Message::TicketRenew(TicketRenew { ticket: forged }),
        )
        .unwrap();
        assert_eq!(peer.ticket().unwrap().expires_at, renewed.expires_at);
    }

    #[test]
    fn a_digest_without_a_valid_session_signature_is_ignored() {
        let region = RegionKey { x: 0, z: 0 };
        let (mut authority, _peer) = ready_authority();
        let mut host = MockHost::default();
        let mut digest = TickDigest {
            region,
            epoch: 1,
            tick: 40,
            state_hash: [0; 32],
            counts: DigestCounts {
                blocks_changed: 0,
                entities: 0,
                fluid_ticks: 0,
                block_ticks: 0,
            },
            sig: Signature([0; 64]),
        };

        // 没有签名。
        authority
            .handle(&mut host, 0, Message::TickDigest(digest.clone()))
            .unwrap();
        assert!(authority.last_digest(region).is_none());

        // 别的密钥签的。
        digest.sig = Signature(
            SessionKeys::from_seed([0x33; 32]).sign(&digest.signing_bytes()),
        );
        authority
            .handle(&mut host, 0, Message::TickDigest(digest.clone()))
            .unwrap();
        assert!(authority.last_digest(region).is_none());

        // 字段改过但沿用原来的签名。
        let Message::TickDigest(mut tampered) = signed_digest(digest.clone()) else {
            unreachable!();
        };
        tampered.tick += 1;
        authority
            .handle(&mut host, 0, Message::TickDigest(tampered))
            .unwrap();
        assert!(authority.last_digest(region).is_none());

        // 会话密钥签的原摘要才记下。
        authority
            .handle(&mut host, 0, signed_digest(digest))
            .unwrap();
        assert_eq!(authority.last_digest(region).unwrap().tick, 40);
    }

    #[test]
    fn handshake_issues_a_signed_ticket_for_the_session_key() {
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut client_host = MockHost::default();
        let mut server_host = MockHost::default();
        peer.start(&mut client_host);
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);

        let ticket = peer.ticket().expect("ticket");
        let authority_pubkey = peer.authority_pubkey().expect("authority pubkey");
        assert_eq!(ticket.session_pubkey, peer.session_pubkey().unwrap());
        assert!(crate::ticket::verify_ticket(&authority_pubkey, ticket));
        let mut tampered = ticket.clone();
        tampered.epoch += 1;
        assert!(!crate::ticket::verify_ticket(&authority_pubkey, &tampered));

        // 同一个权威进程里重连，票据用同一把密钥重签，权威公钥不变。
        let mut reconnected = PeerCore::new(peer_config(), ContentCache::new());
        let mut second_host = MockHost::default();
        reconnected.start(&mut second_host);
        relay(&mut second_host, &mut server_host, &mut authority, &mut reconnected);
        assert_eq!(reconnected.state(), PeerState::Ready);
        assert_eq!(reconnected.authority_pubkey(), Some(authority_pubkey));
        assert!(crate::ticket::verify_ticket(
            &authority_pubkey,
            reconnected.ticket().unwrap()
        ));
    }

    #[test]
    fn older_digests_are_ignored_and_duplicates_are_idempotent() {
        let region = RegionKey { x: 0, z: 0 };
        let (mut authority, _peer) = ready_authority();
        let mut host = MockHost::default();
        let digest = |tick: u64, hash: [u8; 32]| TickDigest {
            region,
            epoch: 1,
            tick,
            state_hash: hash,
            counts: DigestCounts {
                blocks_changed: 0,
                entities: 0,
                fluid_ticks: 0,
                block_ticks: 0,
            },
            sig: Signature([0; 64]),
        };

        // 与权威（MockHost 的摘要恒为 [0; 32]）不一致，进入宽限期。
        authority
            .handle(&mut host, 0, signed_digest(digest(180, [1; 32])))
            .unwrap();
        assert!(authority.digest_mismatch_pending(region));
        assert_eq!(authority.last_digest(region).unwrap().tick, 180);

        // 更早的一致摘要迟到：不记下、不清掉宽限期。
        authority
            .handle(&mut host, 0, signed_digest(digest(40, [0; 32])))
            .unwrap();
        assert!(authority.digest_mismatch_pending(region));
        assert_eq!(authority.last_digest(region).unwrap().tick, 180);
        assert_eq!(authority.last_digest(region).unwrap().state_hash, [1; 32]);

        // 同一个 tick 再报一条不同摘要：忽略。
        authority
            .handle(&mut host, 0, signed_digest(digest(180, [2; 32])))
            .unwrap();
        assert_eq!(authority.last_digest(region).unwrap().state_hash, [1; 32]);

        // 继续报不一致，够 100 tick 才记分歧。
        authority
            .handle(&mut host, 0, signed_digest(digest(280, [1; 32])))
            .unwrap();
        assert!(authority.has_divergence(region));
    }

    #[test]
    fn reconnect_clears_in_progress_blob_pulls() {
        let (mut authority, _peer) = ready_authority();
        let mut host = MockHost::default();
        let blob = BlobId([0x55; 32]);
        assert!(authority.request_blob(&mut host, blob));
        assert!(authority.is_pulling(blob));
        host.take_sent();

        let hello = Hello {
            protocol_version: 1,
            host_api_version: 0,
            content_schema_version: 1,
            world_format_version: 26,
            platform: Platform {
                os: "linux".into(),
                arch: "x86_64".into(),
            },
            cache_digest: [0; 32],
            caps: CapabilityBitmap::NONE,
            local_metrics: LocalMetrics {
                cpu_cores: 1,
                mem_mb: 1,
                uplink_kbps: 1,
                nat_type: NatType::Unknown,
            },
            session_pubkey: test_session_keys().public_key(),
        };
        authority.handle(&mut host, 1, Message::Hello(hello)).unwrap();
        assert!(matches!(
            &host.take_sent()[0].2,
            Message::HelloAck(ack) if ack.accepted
        ));
        assert!(!authority.is_pulling(blob));
        // 新连接上还能重新发起拉取。
        assert!(authority.request_blob(&mut host, blob));
        assert!(authority.is_pulling(blob));
    }

    #[test]
    fn reconnect_clears_digest_comparison_state() {
        let region = RegionKey { x: 0, z: 0 };
        let (mut authority, _peer) = ready_authority();
        let mut host = MockHost::default();
        let mut digest = TickDigest {
            region,
            epoch: 1,
            tick: 180,
            state_hash: [1; 32],
            counts: DigestCounts {
                blocks_changed: 0,
                entities: 0,
                fluid_ticks: 0,
                block_ticks: 0,
            },
            sig: Signature([0; 64]),
        };
        authority
            .handle(&mut host, 0, signed_digest(digest.clone()))
            .unwrap();
        assert!(authority.digest_mismatch_pending(region));

        // 重连：新 HELLO 之后摘要比较状态全部清掉。
        let hello = Hello {
            protocol_version: 1,
            host_api_version: 0,
            content_schema_version: 1,
            world_format_version: 26,
            platform: Platform {
                os: "linux".into(),
                arch: "x86_64".into(),
            },
            cache_digest: [0; 32],
            caps: CapabilityBitmap::NONE,
            local_metrics: LocalMetrics {
                cpu_cores: 1,
                mem_mb: 1,
                uplink_kbps: 1,
                nat_type: NatType::Unknown,
            },
            session_pubkey: test_session_keys().public_key(),
        };
        authority.handle(&mut host, 1, Message::Hello(hello)).unwrap();
        assert!(authority.last_digest(region).is_none());
        assert!(!authority.has_divergence(region));
        assert!(!authority.digest_mismatch_pending(region));

        // 新会话的 tick 可以比旧会话小，重新从宽限期开始。
        digest.tick = 40;
        authority
            .handle(&mut host, 0, signed_digest(digest.clone()))
            .unwrap();
        assert!(authority.digest_mismatch_pending(region));
        assert_eq!(authority.last_digest(region).unwrap().tick, 40);
        digest.tick = 140;
        authority
            .handle(&mut host, 0, signed_digest(digest))
            .unwrap();
        assert!(authority.has_divergence(region));
    }

    #[test]
    fn local_authority_batches_wal_flushes_by_tick() {
        let region = RegionKey { x: 0, z: 0 };
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut client_host = MockHost::default();
        let mut server_host = MockHost::default();
        peer.start(&mut client_host);
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);

        let base_entries = vec![TreeEntry {
            chunk: ChunkPos { x: 0, z: 0 },
            blob: BlobId([0x11; 32]),
            state: [1; 32],
        }];
        let mut local = LocalAuthority::new().with_checkpoint_interval(10_000);
        assert!(local.attach(&mut client_host, region, 1, 40, &base_entries));

        // 第一个区块变更在 tick 41；够 40 tick 才刷盘。
        local.advance(41);
        let data = vec![0x21u8; 64];
        let blob = BlobId(crate::cache::sha256(&data));
        client_host.seed_cache(blob, data);
        assert!(local
            .set_chunk(
                &mut client_host,
                region,
                ChunkPos { x: 1, z: 0 },
                blob,
                [0x21; 32]
            )
            .unwrap());
        // 第一次 drive 重算对账并发 RESUME；裁决回来后区域重新算已对账。
        let report = local.drive(&mut client_host, &mut peer);
        assert_eq!(report.resumed, Some(region));
        assert_eq!(client_host.wal_flushes(), 0);
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        let report = local.drive(&mut client_host, &mut peer);
        assert_eq!(report.resumed, None);
        assert_eq!(client_host.wal_flushes(), 0);
        local.advance(81);
        local.drive(&mut client_host, &mut peer);
        assert_eq!(client_host.wal_flushes(), 1);
        local.advance(120);
        local.drive(&mut client_host, &mut peer);
        assert_eq!(client_host.wal_flushes(), 1);

        // 落检查点前把还没刷盘的追加记录刷掉。
        local.advance(121);
        let data = vec![0x22u8; 64];
        let blob = BlobId(crate::cache::sha256(&data));
        client_host.seed_cache(blob, data);
        assert!(local
            .set_chunk(
                &mut client_host,
                region,
                ChunkPos { x: 2, z: 0 },
                blob,
                [0x22; 32]
            )
            .unwrap());
        assert!(local.checkpoint_now(&mut client_host, &mut peer, region));
        assert_eq!(client_host.wal_flushes(), 2);
        local.drive(&mut client_host, &mut peer);
        assert_eq!(client_host.wal_flushes(), 2);
    }

    #[test]
    fn local_authority_waits_for_the_initial_checkpoint_before_periodic_ones() {
        let region = RegionKey { x: 0, z: 0 };
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut client_host = MockHost::default();
        let mut server_host = MockHost::default();
        peer.start(&mut client_host);
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);

        let mut local = LocalAuthority::new().with_checkpoint_interval(600);
        assert!(local.attach(&mut client_host, region, 1, 0, &[]));
        local.advance(700);
        let report = local.drive(&mut client_host, &mut peer);
        assert_eq!(report.checkpoints, 0);
        assert!(local.owner(region).unwrap().checkpoint_due(600));

        assert!(local.checkpoint_now(&mut client_host, &mut peer, region));
        assert!(!local.owner(region).unwrap().checkpoint_due(600));
        local.advance(1301);
        let report = local.drive(&mut client_host, &mut peer);
        assert_eq!(report.checkpoints, 1);
    }

    #[test]
    fn local_authority_uses_default_wal_limits_and_stops_at_the_age_limit() {
        let region = RegionKey { x: 0, z: 0 };
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut client_host = MockHost::default();
        let mut server_host = MockHost::default();
        peer.start(&mut client_host);
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);

        let mut local = LocalAuthority::new().with_checkpoint_interval(1000);
        assert!(local.attach(&mut client_host, region, 1, 40, &[]));
        let owner = local.owner(region).unwrap();
        assert_eq!(
            owner.wal_limit(),
            Some(crate::local::DEFAULT_WAL_LIMIT_BYTES)
        );
        assert_eq!(
            owner.wal_age_limit(),
            Some(crate::local::DEFAULT_WAL_AGE_MS)
        );

        let data = vec![0x51u8; 64];
        let blob = BlobId(crate::cache::sha256(&data));
        client_host.seed_cache(blob, data);
        client_host.set_clock(1_000);
        local.advance(41);
        assert!(local
            .set_chunk(&mut client_host, region, ChunkPos { x: 0, z: 0 }, blob, [1; 32])
            .unwrap());

        // 时间过了默认的 30 分钟：拒写并停 tick。
        client_host.set_clock(1_000 + crate::local::DEFAULT_WAL_AGE_MS);
        local.advance(42);
        let refused = local.set_chunk(
            &mut client_host,
            region,
            ChunkPos { x: 1, z: 0 },
            blob,
            [2; 32],
        );
        assert!(matches!(refused, Err(WalError::Expired { .. })));
        assert!(!local.can_tick(region));
        assert!(local.is_blocked(region));

        // 停 tick 后照样能对账：先发确认用 RESUME，裁决回来落检查点并恢复 tick。
        let report = local.drive(&mut client_host, &mut peer);
        assert_eq!(report.resumed, Some(region));
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        let report = local.drive(&mut client_host, &mut peer);
        assert_eq!(report.checkpoints, 1);
        assert!(local.can_tick(region));
        local.advance(43);
        assert!(local
            .set_chunk(&mut client_host, region, ChunkPos { x: 1, z: 0 }, blob, [2; 32])
            .unwrap());
    }

    #[test]
    fn local_authority_stops_ticking_when_the_wal_is_full() {
        let region = RegionKey { x: 0, z: 0 };
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut client_host = MockHost::default();
        let mut server_host = MockHost::default();
        peer.start(&mut client_host);
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);

        let mut local = LocalAuthority::new().with_checkpoint_interval(1000);
        assert!(local.attach(&mut client_host, region, 1, 40, &[]));
        let data = vec![0x41u8; 64];
        let blob = BlobId(crate::cache::sha256(&data));
        client_host.seed_cache(blob, data);

        // 第一条记录先写进去，再把上限设成刚好装两条。
        local.advance(41);
        assert!(local
            .set_chunk(&mut client_host, region, ChunkPos { x: 0, z: 0 }, blob, [1; 32])
            .unwrap());
        let used = local.owner(region).unwrap().wal_bytes();
        assert!(local.set_wal_limit(region, used * 2));
        local.advance(42);
        assert!(local
            .set_chunk(&mut client_host, region, ChunkPos { x: 1, z: 0 }, blob, [2; 32])
            .unwrap());
        let used = local.owner(region).unwrap().wal_bytes();
        assert!(local.set_wal_limit(region, used));

        // 第三条写不下：区域停 tick，tick 不再跟着 game tick 走。
        local.advance(43);
        let refused = local.set_chunk(
            &mut client_host,
            region,
            ChunkPos { x: 2, z: 0 },
            blob,
            [3; 32],
        );
        assert!(matches!(refused, Err(WalError::Full { .. })));
        assert!(!local.can_tick(region));
        assert!(local.is_blocked(region));
        local.advance(44);
        assert_eq!(local.owner(region).unwrap().tick(), 43);

        // 停 tick 的区域照样能收到判定：先发确认用 RESUME，裁决回来落检查点并裁剪。
        let report = local.drive(&mut client_host, &mut peer);
        assert_eq!(report.resumed, Some(region));
        assert_eq!(report.checkpoints, 0);
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.acked_seq(region, 1), 2);
        let report = local.drive(&mut client_host, &mut peer);
        assert_eq!(report.checkpoints, 1);
        let owner = local.owner(region).unwrap();
        assert_eq!(owner.wal().len(), 1);
        assert_eq!(
            owner.resume_ranges(),
            vec![ResumeRange {
                region,
                epoch: 1,
                from_seq: 2,
                to_seq: 2
            }]
        );

        // 裁剪腾出空间后恢复 tick，新变更写得进去。
        assert!(local.can_tick(region));
        assert!(!local.is_blocked(region));
        local.advance(200);
        assert_eq!(local.owner(region).unwrap().tick(), 200);
        assert!(local
            .set_chunk(&mut client_host, region, ChunkPos { x: 3, z: 0 }, blob, [4; 32])
            .unwrap());
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
    }

    #[test]
    fn divergence_report_leads_to_a_rollback_to_the_last_shared_checkpoint() {
        let region = RegionKey { x: 0, z: 0 };
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut client_host = MockHost::default();
        let mut server_host = MockHost::default();
        peer.start(&mut client_host);
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);

        // 两边各有一个 tick 40 的检查点：客户端把它报给权威，权威再通过 tip 下发回客户端。
        let tree = Tree {
            region,
            chunks: Vec::new(),
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        let checkpoint = Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [5; 32],
            created_ms: 0,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        let checkpoint_id = checkpoint.id().unwrap();
        client_host.seed_cache(tree_id, tree_bytes);
        assert!(peer.send_checkpoint_tips(&mut client_host, region, vec![checkpoint]));
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert!(authority.checkpoints().tips().contains(&checkpoint_id));
        assert!(peer.report_assets(&mut client_host, true, String::new()));
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert!(peer.checkpoints().tips().contains(&checkpoint_id));

        // 客户端报一个与权威不一致的摘要。MockHost 的 state_hash 是 [0; 32]。
        let mut digest = TickDigest {
            region,
            epoch: 1,
            tick: 1240,
            state_hash: [9; 32],
            counts: DigestCounts {
                blocks_changed: 0,
                entities: 0,
                fluid_ticks: 0,
                block_ticks: 0,
            },
            sig: Signature([0; 64]),
        };
        authority
            .handle(&mut server_host, 0, signed_digest(digest.clone()))
            .unwrap();
        assert!(!authority.has_divergence(region));
        digest.tick = 1340;
        authority
            .handle(&mut server_host, 0, signed_digest(digest))
            .unwrap();
        assert!(authority.has_divergence(region));

        // 权威发分歧报告 → 客户端回本地检查点清单 → 权威选中共同的 tick 40 → 客户端收到回滚目标。
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        let rollback = *peer.rollback().expect("rollback target");
        assert_eq!(rollback.region, region);
        assert_eq!(rollback.epoch, 1);
        assert_eq!(rollback.tick, 40);
        assert_eq!(rollback.blob, tree_id);
        assert_eq!(peer.state(), PeerState::Ready);
        assert!(peer.cache().contains(&tree_id));
        assert!(peer.checkpoints().tree_entries(tree_id).is_some());
        assert_eq!(peer.take_rollback(), Some(rollback));
        assert!(peer.rollback().is_none());
    }

    #[test]
    fn rollback_drops_the_region_table_and_rebuilds_from_the_rollback_tick() {
        let region = RegionKey { x: 0, z: 0 };
        let (mut authority, _peer) = ready_authority();
        let mut host = MockHost::default();
        let entries = vec![TreeEntry {
            chunk: ChunkPos { x: 0, z: 0 },
            blob: BlobId([0x11; 32]),
            state: [1; 32],
        }];
        let tree = Tree {
            region,
            chunks: entries.clone(),
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        authority.checkpoints.ingest_blob(tree_id, &tree_bytes, None);
        let checkpoint = Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [5; 32],
            created_ms: 0,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        authority.checkpoints.insert_tips(region, &[checkpoint]);
        authority
            .handle(
                &mut host,
                0,
                Message::StateDelta(StateDelta {
                    region,
                    epoch: 1,
                    from_tick: 40,
                    to_tick: 41,
                    changes: Vec::new(),
                }),
            )
            .unwrap();
        assert_eq!(authority.region_state(region).unwrap().tick(), 41);

        authority.divergences.insert(
            region,
            TickDigest {
                region,
                epoch: 1,
                tick: 50,
                state_hash: [9; 32],
                counts: DigestCounts {
                    blocks_changed: 0,
                    entities: 0,
                    fluid_ticks: 0,
                    block_ticks: 0,
                },
                sig: Signature([0; 64]),
            },
        );
        authority
            .handle(
                &mut host,
                1,
                Message::CheckpointList(CheckpointList {
                    region,
                    epoch: 1,
                    marks: vec![CheckpointMark {
                        tick: 40,
                        hash: [5; 32],
                    }],
                }),
            )
            .unwrap();
        let sent = host.take_sent();
        assert!(sent.iter().any(|(_, _, message)| matches!(
            message,
            Message::RollbackTo(rollback) if rollback.tick == 40 && rollback.blob == tree_id
        )));
        assert!(authority.region_state(region).is_none());

        // 客户端回到 tick 40 后从这里重发增量，权威用回滚点的 tree 重新建表。
        authority
            .handle(
                &mut host,
                0,
                Message::StateDelta(StateDelta {
                    region,
                    epoch: 1,
                    from_tick: 40,
                    to_tick: 41,
                    changes: vec![TreeEntry {
                        chunk: ChunkPos { x: 1, z: 0 },
                        blob: BlobId([0x22; 32]),
                        state: [2; 32],
                    }],
                }),
            )
            .unwrap();
        let state = authority.region_state(region).unwrap();
        assert_eq!(state.tick(), 41);
        assert_eq!(
            state.chunk(ChunkPos { x: 1, z: 0 }).unwrap().blob,
            BlobId([0x22; 32])
        );
    }

    #[test]
    fn rollback_requests_a_checkpoint_tree_it_does_not_have() {
        let region = RegionKey { x: 0, z: 0 };
        let (mut authority, _peer) = ready_authority();
        let mut host = MockHost::default();
        let tree_id = BlobId([0x44; 32]);
        let checkpoint = Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [5; 32],
            created_ms: 0,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        authority.checkpoints.insert_tips(region, &[checkpoint]);
        authority.divergences.insert(
            region,
            TickDigest {
                region,
                epoch: 1,
                tick: 50,
                state_hash: [9; 32],
                counts: DigestCounts {
                    blocks_changed: 0,
                    entities: 0,
                    fluid_ticks: 0,
                    block_ticks: 0,
                },
                sig: Signature([0; 64]),
            },
        );
        authority
            .handle(
                &mut host,
                1,
                Message::CheckpointList(CheckpointList {
                    region,
                    epoch: 1,
                    marks: vec![CheckpointMark {
                        tick: 40,
                        hash: [5; 32],
                    }],
                }),
            )
            .unwrap();
        let sent = host.take_sent();
        assert!(sent.iter().any(|(_, _, message)| matches!(
            message,
            Message::RollbackTo(rollback) if rollback.blob == tree_id
        )));
        assert!(sent.iter().any(|(_, _, message)| matches!(
            message,
            Message::BlobReq(request) if request.blob == tree_id
        )));
    }

    #[test]
    fn checkpoint_list_without_divergence_is_ignored_and_no_common_mark_falls_back_to_authority() {
        let region = RegionKey { x: 0, z: 0 };
        let mut authority = AuthorityCore::new(authority_config());
        let mut host = MockHost::default();
        let tree_id = BlobId([0x44; 32]);
        let checkpoint = Checkpoint {
            region,
            epoch: 1,
            tick: 80,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [7; 32],
            created_ms: 0,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        authority.checkpoints.insert_tips(region, &[checkpoint]);
        let list = |marks: Vec<CheckpointMark>| CheckpointList {
            region,
            epoch: 1,
            marks,
        };

        // 没有分歧记录时忽略清单。
        authority.on_checkpoint_list(&mut host, list(Vec::new()));
        assert!(host.take_sent().is_empty());

        // 有分歧记录、没有共同检查点时以权威已知的最新检查点为准。
        let digest = TickDigest {
            region,
            epoch: 1,
            tick: 120,
            state_hash: [1; 32],
            counts: DigestCounts {
                blocks_changed: 0,
                entities: 0,
                fluid_ticks: 0,
                block_ticks: 0,
            },
            sig: Signature([0; 64]),
        };
        authority.divergences.insert(region, digest);
        authority.on_checkpoint_list(
            &mut host,
            list(vec![CheckpointMark {
                tick: 40,
                hash: [5; 32],
            }]),
        );
        let sent = host.take_sent();
        assert_eq!(sent.len(), 2);
        assert!(sent.iter().any(|(_, _, message)| matches!(
            message,
            Message::RollbackTo(rollback) if rollback.tick == 80 && rollback.blob == tree_id
        )));
        // 回滚点的 tree 还不在本机，顺手向对端拉取，供回滚后的增量重建区域表。
        assert!(sent.iter().any(|(_, _, message)| matches!(
            message,
            Message::BlobReq(request) if request.blob == tree_id
        )));
    }

    #[test]
    fn local_authority_rolls_back_to_the_authority_checkpoint() {
        let region = RegionKey { x: 0, z: 0 };
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut client_host = MockHost::default();
        let mut server_host = MockHost::default();
        peer.start(&mut client_host);
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);

        // 基线检查点在 tick 40，tree 里一个区块。
        let old_data = vec![0x11u8; 128];
        let old_blob = BlobId(crate::cache::sha256(&old_data));
        assert!(authority.store_blob(old_blob, old_data));
        let base_entries = vec![TreeEntry {
            chunk: ChunkPos { x: 0, z: 0 },
            blob: old_blob,
            state: [1; 32],
        }];
        let tree = Tree {
            region,
            chunks: base_entries.clone(),
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        let checkpoint = signed(Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [0; 32],
            created_ms: 0,
            author: peer_id(),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        }, [0x51; 32]);
        let checkpoint_id = checkpoint.id().unwrap();
        client_host.seed_cache(tree_id, tree_bytes);
        assert!(peer.send_checkpoint_tips(&mut client_host, region, vec![checkpoint]));
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert!(authority.checkpoints().tips().contains(&checkpoint_id));
        assert!(peer.report_assets(&mut client_host, true, String::new()));
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        assert!(peer.checkpoints().tree_entries(tree_id).is_some());

        // 本机权威接管后写一条变更。
        let mut local = LocalAuthority::new().with_checkpoint_interval(600);
        assert!(local.attach(&mut client_host, region, 1, 40, &base_entries));
        local.advance(41);
        let new_data = vec![0x22u8; 128];
        let new_blob = BlobId(crate::cache::sha256(&new_data));
        client_host.seed_cache(new_blob, new_data);
        assert!(local
            .set_chunk(
                &mut client_host,
                region,
                ChunkPos { x: 0, z: 0 },
                new_blob,
                [2; 32]
            )
            .unwrap());
        assert_eq!(local.owner(region).unwrap().wal().len(), 1);

        // 权威要求回到 tick 40 的检查点；客户端拉 tree，drive 消费这条要求。
        peer.handle(
            &mut client_host,
            0,
            Message::RollbackTo(RollbackTo {
                region,
                epoch: 1,
                tick: 40,
                blob: tree_id,
            }),
        )
        .unwrap();
        relay(&mut client_host, &mut server_host, &mut authority, &mut peer);
        let report = local.drive(&mut client_host, &mut peer);
        assert_eq!(
            report.rollback,
            Some(RollbackReport {
                region,
                epoch: 1,
                tick: 40,
                records: 1
            })
        );
        let owner = local.owner(region).unwrap();
        assert_eq!(owner.tick(), 40);
        assert_eq!(owner.wal().len(), 0);
        assert!(owner.resume_ranges().is_empty());
        assert_eq!(owner.chunk(ChunkPos { x: 0, z: 0 }), Some(base_entries[0]));
        assert!(peer.rollback().is_none());
    }

    #[test]
    fn a_ready_peer_prefetches_the_next_manifest_assets_and_stays_ready() {
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);
        let current_assets = peer.manifest().unwrap().assets.len();
        let current_hash = peer.manifest().unwrap().signing_bytes();

        // 权威换了下一版资源包：多一个文件。客户端在 Ready 里重取清单并预取这个文件。
        let next_data = b"next-pack-file".to_vec();
        let next_blob = BlobId(crate::cache::sha256(&next_data));
        assert!(
            authority
                .store_blob(next_blob, next_data.clone())
        );
        authority.config.manifest.assets.push(BlobEntry {
            blob: next_blob,
            size: next_data.len() as u32,
            hash: crate::cache::sha256(&next_data),
            sig: Signature([0; 64]),
        });
        assert!(peer.request_prefetch(&mut peer_host));
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);

        assert_eq!(peer.state(), PeerState::Ready);
        assert!(peer.has_blob(&next_blob));
        // 当前会话的清单不变，装的还是原来的包。
        assert_eq!(peer.manifest().unwrap().assets.len(), current_assets);
        assert_eq!(peer.manifest().unwrap().signing_bytes(), current_hash);
        assert!(peer.pinned_content().contains(&next_blob));
        // 下一次进服用同一份缓存和已经变过的清单：不再缺对象，握手直接到 Ready。
        let cache = peer.cache().clone();
        let mut next = PeerCore::new(peer_config(), cache.clone());
        let mut next_host = MockHost::default();
        next.start(&mut next_host);
        relay(&mut next_host, &mut server_host, &mut authority, &mut next);
        assert_eq!(next.state(), PeerState::Ready);
        assert!(
            cache.missing(next.manifest().unwrap()).is_empty(),
            "下一版清单还有缓存里没有的对象"
        );
    }

    #[test]
    fn prefetch_request_is_sent_on_the_ready_tick_interval() {
        let mut authority = AuthorityCore::new(authority_config());
        let mut peer = PeerCore::new(peer_config(), ContentCache::new());
        let mut server_host = MockHost::default();
        let mut peer_host = MockHost::default();
        peer.start(&mut peer_host);
        relay(&mut peer_host, &mut server_host, &mut authority, &mut peer);
        assert_eq!(peer.state(), PeerState::Ready);
        peer_host.take_sent();

        // game_tick 从 Ready 前的值接着涨；跑到下一个预取间隔的整拍应发出一条预取请求。
        let start = peer.game_tick_for_tests();
        let mut sent = false;
        for _ in 0..crate::peer::PREFETCH_INTERVAL_TICKS {
            peer.on_tick(&mut peer_host);
            for (_, _, message) in peer_host.take_sent() {
                if message.kind() == MessageType::ManifestPrefetchReq {
                    sent = true;
                }
            }
        }
        assert!(sent, "Ready 后一个预取间隔内应发出清单预取请求");
        assert!(peer.game_tick_for_tests() > start);
    }
}
