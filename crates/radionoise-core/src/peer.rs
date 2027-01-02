//! 加入方的握手状态机（HELLO → ACK → MANIFEST → FETCH → GRANT）。
//! 只做决定，不碰网络；发消息走 `Host`。
use std::collections::{HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};

use radionoise_wire::Versions;
use radionoise_wire::chunking::{ChunkList, reassemble};
use radionoise_wire::checkpoint::{Checkpoint, ChunkPos, Tree};
use radionoise_wire::messages::{
    AssetReport, BlobChunk, BlobId, BlobReq, CapabilityBitmap, Channel, CheckpointList,
    CheckpointTips, ChunkData, ChunkIndex, ChunkIndexReq, ChunkReq, DigestCounts, EntityId, Epoch,
    Grant, Hello, LeaseKeepalive, LocalMetrics, ManifestKind, ManifestPrefetchReq, ManifestReq,
    ManifestResp, Message,
    MessageType,
    IdentityList, LongTermIdentity, PatchReq, PatchResp, PeerEndpoint, PeerEntry, Platform, RegionKey,
    PlayerId, RejectReason, Revoke, ResumeBegin, ResumeDecision, ResumeRange, ResumeVerdict,
    RollbackTo,
    SessionTicket, Signature, StateDelta, TicketRenew, TicketRequest, TickAck, TickDigest,
    TickRequest,
};

use crate::cache::ContentCache;
use crate::handover::{Adopted, HandoverBook};
use crate::host::Host;
use crate::state::{CheckpointGraph, RegionState};
use crate::ticket::{SessionKeys, verify_checkpoint_author, verify_signature, verify_ticket};

/// 一次 BLOB_REQ 申请的字节数。分片上限还受对端能力与帧上限约束。
pub const FETCH_CHUNK_LEN: u32 = 256 * 1024;

/// Ready 后隔这么多 tick 向权威重取一次清单，把下一版资源包缺的内容预取进缓存。
pub const PREFETCH_INTERVAL_TICKS: u64 = 1200;

/// 累计计数变回区间计数：宿主计数重置后累计值变小，就直接用新的累计值。
fn counter_delta(total: u64, last: u64) -> u32 {
    let delta = if total >= last { total - last } else { total };
    delta.min(u64::from(u32::MAX)) as u32
}

/// 摘要上报间隔（tick）。协议默认 40 tick = 2 秒。
pub const DIGEST_INTERVAL_TICKS: u64 = 40;
/// 持有租约时发送续租心跳的间隔（tick）。40 的整数倍，和摘要同一拍发出。
pub const KEEPALIVE_INTERVAL_TICKS: u64 = 200;

/// 检查点 tree 还没到时挂起的区块增量上限。
const PENDING_DELTA_LIMIT: usize = 1200;

/// C1 对等连接要用的会话身份：密钥种子、票据与权威公钥。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct C1Identity {
    pub seed: [u8; 32],
    pub ticket: SessionTicket,
    pub authority_pubkey: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerConfig {
    pub world_format_version: u64,
    pub platform: Platform,
    pub caps: CapabilityBitmap,
    pub local_metrics: LocalMetrics,
    /// 长期身份私钥的种子。设置后加入方在握手通过时会绑一次长期身份，检查点也用这把密钥签。
    pub longterm_seed: Option<[u8; 32]>,
    /// 固定的权威票据签名公钥。设置后 `HELLO_ACK` 里的权威公钥必须与它一致，否则握手被拒。
    pub expected_authority: Option<[u8; 32]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerState {
    Idle,
    AwaitHelloAck,
    AwaitManifest,
    Fetching,
    AwaitGrant,
    Ready,
    Rejected,
    Failed,
}

impl PeerState {
    /// 组件导出用的状态码。
    pub const fn code(self) -> u8 {
        match self {
            Self::Idle => 0,
            Self::AwaitHelloAck => 1,
            Self::AwaitManifest => 2,
            Self::Fetching => 3,
            Self::AwaitGrant => 4,
            Self::Ready => 5,
            Self::Rejected => 6,
            Self::Failed => 7,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoreError {
    WrongState {
        state: PeerState,
        message: MessageType,
    },
    Correlation {
        expected: u32,
        got: u32,
    },
    NoPendingRequest,
    UnexpectedData,
    SizeMismatch {
        blob: BlobId,
        expected: usize,
        actual: usize,
    },
    HashMismatch {
        blob: BlobId,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rejection {
    Refused(RejectReason),
}

/// 清单里给某个 blob 声明的期望值，拉完时用来校验。
#[derive(Clone, Copy, Debug)]
struct Expected {
    hash: [u8; 32],
    size: Option<u32>,
}

pub struct PeerCore {
    config: PeerConfig,
    cache: ContentCache,
    state: PeerState,
    next_corr: u32,
    pending_corr: Option<u32>,
    /// 在途的 RESUME 请求的 corr；与其它请求分开，拉 blob 时不会互相覆盖。
    resume_corr: Option<u32>,
    ticket: Option<SessionTicket>,
    /// 这次会话的密钥；`HELLO` 里给的是它的公钥，票据里的 `session_pubkey` 要对上。
    session_keys: Option<SessionKeys>,
    /// 这次会话密钥的种子；C1 对等连接用同一把密钥。
    session_seed: Option<[u8; 32]>,
    /// 权威在 `HELLO_ACK` 里给的票据签名公钥。
    authority_pubkey: Option<[u8; 32]>,
    /// 因为验签不过被丢掉的检查点数。
    rejected_checkpoints: u64,
    /// 长期身份私钥；来自配置里的种子，用于身份绑定与检查点签名。
    longterm_keys: Option<SessionKeys>,
    /// 下一次允许发 `TICKET_REQUEST` 的时刻；续到票后归零。
    ticket_request_at: i64,
    manifest: Option<ManifestResp>,
    grant: Option<Grant>,
    server_caps: CapabilityBitmap,
    lease_epochs: HashMap<RegionKey, Epoch>,
    queue: VecDeque<BlobId>,
    current: Option<BlobId>,
    offset: u32,
    part: Vec<u8>,
    expected: HashMap<BlobId, Expected>,
    chunk_list: Option<ChunkList>,
    chunk_parts: HashMap<BlobId, Vec<u8>>,
    chunk_waiting: Vec<BlobId>,
    chunk_failed: bool,
    resume_verdict: Option<ResumeVerdict>,
    /// 最近一次 RESUME 发出去的摘要，收到裁决时用来确认序号。
    pending_resume: Vec<ResumeRange>,
    /// 权威确认到的序号，按 `(region, epoch)`。
    acked: HashMap<(RegionKey, Epoch), u64>,
    /// 最近一次权威要求回滚到的检查点。
    rollback: Option<RollbackTo>,
    /// 还没到 Ready 时收到的检查点图对象，进入 Ready 后再拉取并入库。
    deferred_graph: Vec<BlobId>,
    /// 等补丁应答的目标 blob → 请求时使用的基线。
    pending_patches: HashMap<BlobId, BlobId>,
    /// 上次上报摘要时各区域的累计计数，用来算区间差值。
    digest_totals: HashMap<RegionKey, (u64, u64, u64, u64)>,
    /// 每个 `(region, epoch)` 下一个要发的 tick 操作序号。
    tick_next: HashMap<(RegionKey, Epoch), u64>,
    /// 已发出、还没收到接受应答的 tick 操作。
    tick_pending: VecDeque<TickRequest>,
    rejection: Option<Rejection>,
    game_tick: u64,
    fetch_total: u64,
    fetch_done: u64,
    fetch_known: bool,
    checkpoints: CheckpointGraph,
    regions: HashMap<RegionKey, RegionState>,
    /// 检查点 tree 还没到、暂时接不上的状态增量，按到达顺序。
    pending_deltas: Vec<StateDelta>,
    focus: Option<ChunkPos>,
    /// 边界实体交接的发端与收端状态。
    handover: HandoverBook,
    /// 已接管、等适配器按 `catch_up` 补 tick 的实体，按到达顺序。
    adopted: VecDeque<Adopted>,
    /// 本机上报给权威的 C1 候选地址。
    local_endpoints: Vec<String>,
    /// 权威最近一次 `PEER_LIST` 给的同房间对等方。
    peers: Vec<PeerEntry>,
    /// 权威下发的已知玩家长期公钥（含离线玩家），按玩家记。
    known_identities: HashMap<PlayerId, [u8; 32]>,
    /// 候选地址改过、等下一条消息发 `PEER_ENDPOINT`。
    announce_pending: bool,
    /// 在途的清单预取请求的 corr。
    prefetch_corr: Option<u32>,
    /// 下一版清单里已经预取进来、当前会话清单还没引用的对象。
    prefetched: Vec<BlobId>,
}

impl PeerCore {
    pub fn new(config: PeerConfig, cache: ContentCache) -> Self {
        let longterm_keys = config.longterm_seed.map(SessionKeys::from_seed);
        Self {
            config,
            cache,
            state: PeerState::Idle,
            next_corr: 0,
            pending_corr: None,
            resume_corr: None,
            ticket: None,
            session_keys: None,
            session_seed: None,
            authority_pubkey: None,
            rejected_checkpoints: 0,
            longterm_keys,
            ticket_request_at: 0,
            manifest: None,
            grant: None,
            server_caps: CapabilityBitmap::NONE,
            lease_epochs: HashMap::new(),
            queue: VecDeque::new(),
            current: None,
            offset: 0,
            part: Vec::new(),
            expected: HashMap::new(),
            chunk_list: None,
            chunk_parts: HashMap::new(),
            chunk_waiting: Vec::new(),
            chunk_failed: false,
            resume_verdict: None,
            pending_resume: Vec::new(),
            acked: HashMap::new(),
            rollback: None,
            deferred_graph: Vec::new(),
            pending_patches: HashMap::new(),
            digest_totals: HashMap::new(),
            tick_next: HashMap::new(),
            tick_pending: VecDeque::new(),
            rejection: None,
            game_tick: 0,
            fetch_total: 0,
            fetch_done: 0,
            fetch_known: true,
            checkpoints: CheckpointGraph::new(),
            regions: HashMap::new(),
            pending_deltas: Vec::new(),
            focus: None,
            handover: HandoverBook::new(),
            adopted: VecDeque::new(),
            local_endpoints: Vec::new(),
            peers: Vec::new(),
            known_identities: HashMap::new(),
            announce_pending: false,
            prefetch_corr: None,
            prefetched: Vec::new(),
        }
    }

    #[cfg(test)]
    pub const fn game_tick_for_tests(&self) -> u64 {
        self.game_tick
    }

    pub const fn state(&self) -> PeerState {
        self.state
    }

    pub const fn cache(&self) -> &ContentCache {
        &self.cache
    }

    /// 把宿主缓存里已校验的 blob id 装进内存元数据，不把内容读进组件。
    pub fn preload(&mut self, host: &mut impl Host) {
        for blob in host.cache_load() {
            self.cache.seed(blob);
        }
    }

    pub const fn ticket(&self) -> Option<&SessionTicket> {
        self.ticket.as_ref()
    }

    /// 这次会话的签名公钥；发过 `HELLO` 之后才有。
    pub fn session_pubkey(&self) -> Option<[u8; 32]> {
        self.session_keys.as_ref().map(SessionKeys::public_key)
    }

    /// 权威在 `HELLO_ACK` 里给的票据签名公钥。
    pub fn authority_pubkey(&self) -> Option<[u8; 32]> {
        self.authority_pubkey
    }

    /// 长期身份公钥；没有配长期身份时为 `None`。
    pub fn longterm_pubkey(&self) -> Option<[u8; 32]> {
        self.longterm_keys.as_ref().map(SessionKeys::public_key)
    }

    /// 用长期身份私钥签检查点；没有配长期身份时返回零签名。
    pub fn sign_checkpoint(&self, checkpoint: &Checkpoint) -> Signature {
        self.longterm_keys
            .as_ref()
            .map_or(Signature([0; 64]), |keys| keys.sign_checkpoint(checkpoint))
    }

    /// C1 对等连接要用的身份；还没握手或票据未到时返回 `None`。
    pub fn c1_identity(&self) -> Option<C1Identity> {
        Some(C1Identity {
            seed: self.session_seed?,
            ticket: self.ticket.clone()?,
            authority_pubkey: self.authority_pubkey?,
        })
    }

    /// 本机上报给权威的 C1 候选地址。
    pub fn local_endpoints(&self) -> &[String] {
        &self.local_endpoints
    }

    /// 权威最近一次 `PEER_LIST` 给的同房间对等方。
    pub fn peers(&self) -> &[PeerEntry] {
        &self.peers
    }

    /// 因为验签不过被丢掉的检查点数。
    pub const fn rejected_checkpoint_count(&self) -> u64 {
        self.rejected_checkpoints
    }

    /// 对端检查点是否可信：签名与内置的作者公钥相符，作者在目录里时公钥与目录登记一致。
    fn checkpoint_allowed(&self, checkpoint: &Checkpoint) -> bool {
        if !verify_checkpoint_author(checkpoint) {
            return false;
        }
        if let Some(entry) = self
            .peers
            .iter()
            .find(|entry| entry.player == checkpoint.author)
            && let Some(pubkey) = entry.long_term_pubkey
        {
            return checkpoint.author_pubkey == pubkey;
        }
        match self.known_identities.get(&checkpoint.author) {
            Some(pubkey) => checkpoint.author_pubkey == *pubkey,
            None => true,
        }
    }

    /// 去掉 tip 里验签不过的检查点，记下个数。
    fn verified_tips(&mut self, mut tips: Vec<Checkpoint>) -> Vec<Checkpoint> {
        let before = tips.len();
        tips.retain(|tip| self.checkpoint_allowed(tip));
        self.rejected_checkpoints += (before - tips.len()) as u64;
        tips
    }

    /// 收进来的 blob 是检查点时先验签再入图。
    fn ingest_checked(&mut self, blob: BlobId, data: &[u8]) -> Vec<BlobId> {
        if let Ok(checkpoint) = Checkpoint::from_bytes(data)
            && !self.checkpoint_allowed(&checkpoint)
        {
            self.rejected_checkpoints += 1;
            return Vec::new();
        }
        self.checkpoints.ingest_blob(blob, data, self.focus)
    }

    /// 设置本机的 C1 候选地址。`Ready` 时立刻发 `PEER_ENDPOINT`，否则等进入 `Ready` 后的 tick。
    pub fn set_peer_endpoints(&mut self, host: &mut impl Host, endpoints: &[String]) -> bool {
        self.local_endpoints = endpoints
            .iter()
            .map(|endpoint| endpoint.trim().to_string())
            .filter(|endpoint| !endpoint.is_empty())
            .collect();
        self.announce_pending = true;
        self.announce_peer_endpoints(host)
    }

    /// 客户端缓存里要保留的 blob：资源包清单、检查点 tip 的 tree 与区块、当前区域表，以及还在路上的对象。
    pub fn pinned_content(&self) -> Vec<BlobId> {
        let mut blobs = Vec::new();
        if let Some(manifest) = &self.manifest {
            blobs.extend(manifest.logic.iter().map(|entry| entry.blob));
            blobs.extend(manifest.assets.iter().map(|entry| entry.blob));
            blobs.extend(manifest.data.iter().map(|entry| entry.blob));
        }
        for id in self.checkpoints.tips() {
            blobs.push(id);
            if let Some(checkpoint) = self.checkpoints.checkpoint(id) {
                blobs.push(checkpoint.tree);
                if let Some(entries) = self.checkpoints.tree_entries(checkpoint.tree) {
                    blobs.extend(entries.iter().map(|entry| entry.blob));
                }
            }
        }
        for region in self.regions.values() {
            blobs.extend(region.chunks().map(|entry| entry.blob));
        }
        if let Some(current) = self.current {
            blobs.push(current);
        }
        blobs.extend(self.expected.keys().copied());
        blobs.extend(self.prefetched.iter().copied());
        blobs.extend(self.queue.iter().copied());
        blobs.extend(self.deferred_graph.iter().copied());
        blobs.extend(self.pending_patches.keys().copied());
        blobs.sort_by_key(|blob| blob.0);
        blobs.dedup();
        blobs
    }

    /// 宿主从缓存里删掉这些对象后调用：把它们从缓存元数据里去掉，之后缺少时会重新请求。
    pub fn forget_cached(&mut self, blobs: &[BlobId]) {
        for blob in blobs {
            self.cache.remove(blob);
        }
    }

    /// 发一条 `PEER_ENDPOINT`；没有候选地址且还没清过时不发。返回是否发出。
    fn announce_peer_endpoints(&mut self, host: &mut impl Host) -> bool {
        if self.state != PeerState::Ready || !self.announce_pending {
            return false;
        }
        host.send(
            Channel::Control,
            0,
            Message::PeerEndpoint(PeerEndpoint {
                endpoints: self.local_endpoints.clone(),
            }),
        );
        self.announce_pending = false;
        true
    }

    pub const fn manifest(&self) -> Option<&ManifestResp> {
        self.manifest.as_ref()
    }

    /// 本机缓存里是否已有这个对象。
    pub fn has_blob(&self, blob: &BlobId) -> bool {
        self.cache.contains(blob)
    }

    /// Ready 后向权威重取一次清单；没有在途预取且当前没有对象在下载时发出，返回是否发出。
    pub fn request_prefetch(&mut self, host: &mut impl Host) -> bool {
        if self.state != PeerState::Ready
            || self.prefetch_corr.is_some()
            || self.current.is_some()
            || self.manifest.is_none()
        {
            return false;
        }
        let corr = self.send(
            host,
            Message::ManifestPrefetchReq(ManifestPrefetchReq {}),
        );
        self.prefetch_corr = Some(corr);
        true
    }

    pub fn checkpoints(&self) -> &CheckpointGraph {
        &self.checkpoints
    }

    pub fn region_state(&self, region: RegionKey) -> Option<&RegionState> {
        self.regions.get(&region)
    }

    /// 玩家所在区块，用来决定区块快照的拉取顺序；宿主每 tick 更新。
    pub fn set_focus(&mut self, focus: Option<ChunkPos>) {
        self.focus = focus;
    }

    /// Ready 之后交出本地 WAL 摘要，等权威裁决。返回是否发出。
    pub fn resume(
        &mut self,
        host: &mut impl Host,
        last_seen_epoch: Epoch,
        wal_summary: Vec<ResumeRange>,
    ) -> bool {
        if self.state != PeerState::Ready || self.resume_corr.is_some() {
            return false;
        }
        let Some(ticket) = self.ticket.as_ref() else {
            return false;
        };
        let room_id = ticket.room_id;
        self.pending_resume = wal_summary.clone();
        let corr = self.send(
            host,
            Message::ResumeBegin(ResumeBegin {
                room_id,
                last_seen_epoch,
                wal_summary,
            }),
        );
        self.resume_corr = Some(corr);
        self.resume_verdict = None;
        true
    }

    /// 最近一次 RESUME 的裁决；还没收到时为 `None`。
    pub const fn resume_verdict(&self) -> Option<ResumeVerdict> {
        self.resume_verdict
    }

    /// 最近一次权威要求回滚到的检查点。
    pub const fn rollback(&self) -> Option<&RollbackTo> {
        self.rollback.as_ref()
    }

    /// 取走回滚要求，调用方据此把本地数据回滚到那个检查点。
    pub fn take_rollback(&mut self) -> Option<RollbackTo> {
        self.rollback.take()
    }

    /// 权威对某 `(region, epoch)` 确认到的序号；还没确认过时为 0。
    /// 本地裁剪只该裁到这个序号以内。
    pub fn acked_seq(&self, region: RegionKey, epoch: Epoch) -> u64 {
        self.acked.get(&(region, epoch)).copied().unwrap_or(0)
    }

    /// 按裁决更新权威确认到的序号。Accept 把发的每段确认到段尾；单段 Partial 确认到缺口前一个；
    /// 多段 Partial 对不上具体段，先清掉旧确认；Reject 也清掉。
    fn on_resume_verdict(&mut self, verdict: &ResumeVerdict) {
        let ranges = std::mem::take(&mut self.pending_resume);
        if ranges.is_empty() {
            return;
        }
        match verdict.decision {
            ResumeDecision::Accept => {
                for range in ranges {
                    self.acked.insert((range.region, range.epoch), range.to_seq);
                }
            }
            ResumeDecision::Partial { from_seq } => {
                if let [range] = ranges.as_slice() {
                    let confirmed = from_seq.saturating_sub(1).min(range.to_seq);
                    self.acked.insert((range.region, range.epoch), confirmed);
                } else {
                    for range in ranges {
                        self.acked.remove(&(range.region, range.epoch));
                    }
                }
            }
            ResumeDecision::Reject { .. } => {
                for range in ranges {
                    self.acked.remove(&(range.region, range.epoch));
                }
            }
        }
    }

    /// Ready 之后把本区域的检查点 tip 发给对端；权威会据此拉缺失的父检查点与 tree。
    pub fn send_checkpoint_tips(
        &mut self,
        host: &mut impl Host,
        region: RegionKey,
        tips: Vec<Checkpoint>,
    ) -> bool {
        if self.state != PeerState::Ready {
            return false;
        }
        self.send(host, Message::CheckpointTips(CheckpointTips { region, tips }));
        true
    }

    /// Ready 之后把区块粒度的状态增量发给对端（权威或订阅方）。
    pub fn send_state_delta(&mut self, host: &mut impl Host, delta: StateDelta) -> bool {
        if self.state != PeerState::Ready {
            return false;
        }
        self.send(host, Message::StateDelta(delta));
        true
    }

    /// 本机权威新落的检查点并入本机检查点图：tree 条目入图，检查点成为该区域的 tip；
    /// 图里没有的父检查点向对端拉。之后的周期检查点会接在这个 tip 上。
    pub fn note_local_checkpoint(
        &mut self,
        host: &mut impl Host,
        checkpoint: &Checkpoint,
        tree: &Tree,
    ) {
        let missing_parents: Vec<BlobId> = checkpoint
            .parents
            .iter()
            .filter(|parent| self.checkpoints.checkpoint(**parent).is_none())
            .copied()
            .collect();
        if let Ok(bytes) = tree.to_bytes()
            && let Ok(id) = tree.id()
        {
            self.checkpoints.ingest_blob(id, &bytes, self.focus);
        }
        self.checkpoints
            .insert_tips(checkpoint.region, std::slice::from_ref(checkpoint));
        if !missing_parents.is_empty() {
            self.want_graph(host, &missing_parents);
        }
    }

    /// Ready 之后把本地做不了的 tick 操作交给权威。返回本条的序号；
    /// 不在 Ready 或没有该区域的租约时返回 `None`。
    pub fn request_tick_action(
        &mut self,
        host: &mut impl Host,
        region: RegionKey,
        tick: u64,
        action: Vec<u8>,
    ) -> Option<u64> {
        if self.state != PeerState::Ready {
            return None;
        }
        let grant = self.grant.as_ref()?;
        let lease = grant.leases.iter().find(|lease| lease.region == region)?;
        if lease.expires_at <= host.now_ms() as i64 {
            return None;
        }
        let epoch = lease.epoch;
        let next = self.tick_next.entry((region, epoch)).or_insert(1);
        let seq = *next;
        *next += 1;
        let request = TickRequest {
            region,
            epoch,
            seq,
            tick,
            action,
        };
        self.send(host, Message::TickRequest(request.clone()));
        self.tick_pending.push_back(request);
        Some(seq)
    }

    /// 还没收到接受应答的 tick 操作。
    pub fn pending_tick_actions(&self) -> Vec<TickRequest> {
        self.tick_pending.iter().cloned().collect()
    }

    /// 按发出顺序重发待确认的 tick 操作，返回重发的条数。
    pub fn resend_tick_actions(&mut self, host: &mut impl Host) -> usize {
        if self.state != PeerState::Ready {
            return 0;
        }
        let now = host.now_ms() as i64;
        let Some(grant) = self.grant.as_ref() else {
            return 0;
        };
        let leases = grant.leases.clone();
        // 租约已过期或不在当前租约里的操作不再重发。
        self.tick_pending.retain(|request| {
            leases.iter().any(|lease| {
                lease.region == request.region
                    && lease.epoch == request.epoch
                    && lease.expires_at > now
            })
        });
        let pending: Vec<TickRequest> = self.tick_pending.iter().cloned().collect();
        for request in &pending {
            self.send(host, Message::TickRequest(request.clone()));
        }
        pending.len()
    }

    fn on_tick_ack(&mut self, ack: TickAck) {
        if !ack.accepted {
            return;
        }
        if let Some(position) = self.tick_pending.iter().position(|request| {
            request.region == ack.region && request.epoch == ack.epoch && request.seq == ack.seq
        }) {
            self.tick_pending.remove(position);
        }
    }

    pub const fn grant(&self) -> Option<&Grant> {
        self.grant.as_ref()
    }

    pub const fn server_caps(&self) -> CapabilityBitmap {
        self.server_caps
    }

    pub const fn rejection(&self) -> Option<&Rejection> {
        self.rejection.as_ref()
    }

    /// Ready 之后回报清单里资源包的安装结果。没到 Ready 时不发。
    pub fn report_assets(&mut self, host: &mut impl Host, applied: bool, detail: String) -> bool {
        if self.state != PeerState::Ready {
            return false;
        }
        let Some(manifest) = self.manifest.as_ref() else {
            return false;
        };
        let assets = manifest.assets.iter().map(|entry| entry.blob).collect();
        host.send(
            Channel::Control,
            0,
            Message::AssetReport(AssetReport {
                assets,
                applied,
                detail,
            }),
        );
        true
    }

    /// 本轮清单拉取的进度：已收字节、总字节、总字节是否完整。
    /// 清单里缺失的 blob 只要有一个没声明大小，总字节就不完整，调用方不该拿它算百分比。
    pub fn fetch_progress(&self) -> (u64, u64, bool) {
        let current = if self.fetch_known {
            self.offset as u64
        } else {
            0
        };
        (self.fetch_done + current, self.fetch_total, self.fetch_known)
    }

    /// Ready 之后按内容地址要额外的 blob（P2 状态对象）。返回新排进队列的数量。
    pub fn want(&mut self, host: &mut impl Host, blobs: &[BlobId]) -> usize {
        if self.state != PeerState::Ready {
            return 0;
        }
        let mut added = 0;
        for blob in blobs {
            if self.cache.contains(blob) || self.expected.contains_key(blob) {
                continue;
            }
            self.expected.insert(
                *blob,
                Expected {
                    hash: blob.0,
                    size: None,
                },
            );
            self.queue.push_back(*blob);
            added += 1;
        }
        if self.current.is_none()
            && let Some(blob) = self.queue.pop_front()
        {
            self.begin_blob(host, blob);
        }
        added
    }

    /// 检查点/tree 对象：已经在缓存里的直接读出来并入检查点图，其余交给 `want` 去拉。
    fn want_graph(&mut self, host: &mut impl Host, blobs: &[BlobId]) {
        let mut pending: Vec<BlobId> = blobs.to_vec();
        let mut seen = HashSet::new();
        while let Some(blob) = pending.pop() {
            if !seen.insert(blob) {
                continue;
            }
            if self.cache.contains(&blob) {
                let data = host.cache_read(blob);
                if data.is_empty() {
                    continue;
                }
                pending.extend(self.ingest_checked(blob, &data));
                continue;
            }
            self.want(host, &[blob]);
        }
    }

    /// 进入 Ready 后处理之前收到的检查点图对象。
    fn flush_deferred(&mut self, host: &mut impl Host) {
        if self.deferred_graph.is_empty() {
            return;
        }
        let blobs = std::mem::take(&mut self.deferred_graph);
        self.want_graph(host, &blobs);
    }

    /// 发 HELLO。只在 Idle 状态有效，返回是否发出。
    pub fn start(&mut self, host: &mut impl Host) -> bool {
        if self.state != PeerState::Idle {
            return false;
        }
        let versions = Versions::current(self.config.world_format_version);
        let mut seed = [0u8; 32];
        host.random(&mut seed);
        let keys = SessionKeys::from_seed(seed);
        let session_pubkey = keys.public_key();
        let hello = Hello {
            protocol_version: versions.protocol_version,
            host_api_version: versions.host_api_version,
            content_schema_version: versions.content_schema_version,
            world_format_version: versions.world_format_version,
            platform: self.config.platform.clone(),
            cache_digest: self.cache.digest(),
            caps: self.config.caps,
            local_metrics: self.config.local_metrics,
            session_pubkey,
        };
        self.session_keys = Some(keys);
        self.session_seed = Some(seed);
        let corr = self.send(host, Message::Hello(hello));
        self.pending_corr = Some(corr);
        self.state = PeerState::AwaitHelloAck;
        true
    }

    /// 推进一个游戏 tick。拿到租约之后，每到上报间隔给每个租约发一条 `TICK_DIGEST`（corr 0）；
    /// 到了心跳间隔再发一条 `LEASE_KEEPALIVE`，宿主给不出区域摘要时心跳照发。
    /// 票据剩余不到一半时发续期请求；上次请求过了四分之一有效期还没续上就再试。
    fn maybe_request_ticket(&mut self, host: &mut impl Host, now: i64) {
        let Some(ticket) = self.ticket.as_ref() else {
            return;
        };
        let half = (crate::authority::TICKET_TTL_MS / 2) as i64;
        let retry = (crate::authority::TICKET_TTL_MS / 4) as i64;
        if now < ticket.expires_at - half || now < self.ticket_request_at {
            return;
        }
        self.ticket_request_at = now.saturating_add(retry);
        host.send(
            Channel::Control,
            0,
            Message::TicketRequest(TicketRequest {}),
        );
    }

    /// 权威重签的票据：签名、会话公钥与当前权威公钥都对得上才换上。
    fn on_ticket_renew(&mut self, renew: &TicketRenew) {
        let Some(authority_pubkey) = self.authority_pubkey else {
            return;
        };
        if self.session_pubkey() != Some(renew.ticket.session_pubkey)
            || !verify_ticket(&authority_pubkey, &renew.ticket)
        {
            return;
        }
        self.ticket = Some(renew.ticket.clone());
        self.ticket_request_at = 0;
    }

    pub fn on_tick(&mut self, host: &mut impl Host) {
        self.game_tick += 1;
        if self.state != PeerState::Ready {
            return;
        }
        if self.announce_pending
            || (self.game_tick % KEEPALIVE_INTERVAL_TICKS == 0 && !self.local_endpoints.is_empty())
        {
            self.announce_pending = true;
            self.announce_peer_endpoints(host);
        }
        if self.game_tick % PREFETCH_INTERVAL_TICKS == 0 {
            self.request_prefetch(host);
        }
        let digest_due = self.game_tick % DIGEST_INTERVAL_TICKS == 0;
        let keepalive_due = self.game_tick % KEEPALIVE_INTERVAL_TICKS == 0;
        if !digest_due && !keepalive_due {
            return;
        }
        let now = host.now_ms() as i64;
        self.maybe_request_ticket(host, now);
        let Some(grant) = self.grant.as_ref() else {
            return;
        };
        let leases = grant.leases.clone();
        for lease in leases {
            if lease.expires_at <= now {
                continue;
            }
            if keepalive_due {
                host.send(
                    Channel::Control,
                    0,
                    Message::LeaseKeepalive(LeaseKeepalive {
                        region: lease.region,
                        epoch: lease.epoch,
                    }),
                );
            }
            if !digest_due {
                continue;
            }
            let Some(state_hash) = host.state_hash(lease.region) else {
                continue;
            };
            let totals = host.digest_counts(lease.region);
            let last = self
                .digest_totals
                .get(&lease.region)
                .copied()
                .unwrap_or((0, 0, 0, 0));
            self.digest_totals.insert(lease.region, totals);
            let mut digest = TickDigest {
                region: lease.region,
                epoch: lease.epoch,
                tick: self.game_tick,
                state_hash,
                counts: DigestCounts {
                    blocks_changed: counter_delta(totals.0, last.0),
                    entities: counter_delta(totals.1, last.1),
                    fluid_ticks: counter_delta(totals.2, last.2),
                    block_ticks: counter_delta(totals.3, last.3),
                },
                sig: Signature([0; 64]),
            };
            if let Some(keys) = self.session_keys.as_ref() {
                digest.sig = Signature(keys.sign(&digest.signing_bytes()));
            }
            host.send(Channel::Control, 0, Message::TickDigest(digest));
        }
    }

    /// 处理一条收到的消息。`corr_id` 来自帧头。
    /// 发起一次边界实体交接：冻结实体并在 `Channel::Peer` 上发出 HANDOVER_PREPARE。
    /// 只在 Ready 且这个实体没有在途交接时发出；返回是否发出。
    pub fn begin_handover(
        &mut self,
        host: &mut impl Host,
        entity: EntityId,
        state: Vec<u8>,
        from_epoch: Epoch,
        to_epoch: Epoch,
    ) -> bool {
        if self.state != PeerState::Ready {
            return false;
        }
        let Some(prepare) =
            self.handover
                .begin_outgoing(entity, state, from_epoch, to_epoch, self.game_tick)
        else {
            return false;
        };
        self.next_corr += 1;
        host.send(Channel::Peer, 0, Message::HandoverPrepare(prepare));
        true
    }

    /// 处理对等通道（C1）送来的消息。交接消息只走这里，C0 的 `handle` 不接它们。
    /// 收到 PREPARE 暂存状态并回 READY；READY 用冻结时保存的状态交出 COMMIT，最后 tick 取冻结时的 tick；
    /// 收到 COMMIT 接管实体，结果放进接管队列等适配器取走。
    pub fn handle_peer(
        &mut self,
        host: &mut impl Host,
        corr_id: u32,
        message: Message,
    ) -> Result<(), CoreError> {
        if self.state != PeerState::Ready {
            return Err(CoreError::WrongState {
                state: self.state,
                message: message.kind(),
            });
        }
        match message {
            Message::HandoverPrepare(prepare) => {
                if let Some(ready) = self.handover.on_prepare(&prepare, self.game_tick) {
                    host.send(Channel::Peer, corr_id, Message::HandoverReady(ready));
                }
            }
            Message::HandoverReady(ready) => {
                let Some(outgoing) = self.handover.outgoing(ready.entity).cloned() else {
                    return Ok(());
                };
                if let Some(commit) =
                    self.handover
                        .on_ready(&ready, outgoing.state, outgoing.prepared_tick)
                {
                    host.send(Channel::Peer, corr_id, Message::HandoverCommit(commit));
                }
            }
            Message::HandoverCommit(commit) => {
                if let Some(adopted) = self.handover.on_commit(&commit, self.game_tick) {
                    self.adopted.push_back(adopted);
                }
            }
            other => {
                return Err(CoreError::WrongState {
                    state: self.state,
                    message: other.kind(),
                });
            }
        }
        Ok(())
    }

    /// 取走最早接管的实体，交给适配器补 tick。
    pub fn pop_adopted(&mut self) -> Option<Adopted> {
        self.adopted.pop_front()
    }

    /// 已接管、还没被取走的实体数量。
    pub fn adopted_count(&self) -> u32 {
        self.adopted.len() as u32
    }

    /// 取走全部接管结果，按接管到达顺序。
    pub fn take_adopted(&mut self) -> Vec<Adopted> {
        self.adopted.drain(..).collect()
    }

    /// 某个实体是否正因交接而冻结。
    pub fn handover_frozen(&self, entity: EntityId) -> bool {
        self.handover.frozen(entity)
    }

    /// 取消发端交接，解冻实体。
    pub fn cancel_handover(&mut self, entity: EntityId) -> bool {
        self.handover.cancel_outgoing(entity)
    }

    /// 放弃收端暂存，丢弃收到的状态。
    pub fn cancel_incoming_handover(&mut self, entity: EntityId) -> bool {
        self.handover.cancel_incoming(entity)
    }

    pub fn handle(
        &mut self,
        host: &mut impl Host,
        corr_id: u32,
        message: Message,
    ) -> Result<(), CoreError> {
        if let Message::TicketRenew(renew) = &message {
            self.on_ticket_renew(renew);
            return Ok(());
        }
        if let Message::PeerList(list) = &message {
            let own = self.ticket.as_ref().map(|ticket| ticket.uuid);
            self.peers = list
                .peers
                .iter()
                .filter(|entry| Some(entry.player) != own)
                .cloned()
                .collect();
            return Ok(());
        }
        if let Message::IdentityList(list) = &message {
            self.known_identities = list
                .identities
                .iter()
                .map(|entry| (entry.player, entry.pubkey))
                .collect();
            return Ok(());
        }
        match (self.state, message) {
            (PeerState::AwaitHelloAck, Message::HelloAck(ack)) => {
                self.expect_corr(corr_id)?;
                self.server_caps = ack.server_caps;
                if !ack.accepted {
                    self.rejection = Some(Rejection::Refused(
                        ack.reject_reason.unwrap_or(RejectReason::ProtocolMismatch),
                    ));
                    self.state = PeerState::Rejected;
                    return Ok(());
                }
                let ticket = ack.session_ticket;
                let own = self.session_pubkey();
                if own != Some(ticket.session_pubkey)
                    || !verify_ticket(&ack.authority_pubkey, &ticket)
                {
                    self.rejection = Some(Rejection::Refused(RejectReason::TicketInvalid));
                    self.state = PeerState::Rejected;
                    return Ok(());
                }
                if let Some(expected) = self.config.expected_authority
                    && expected != ack.authority_pubkey
                {
                    self.rejection = Some(Rejection::Refused(RejectReason::TicketInvalid));
                    self.state = PeerState::Rejected;
                    return Ok(());
                }
                self.authority_pubkey = Some(ack.authority_pubkey);
                self.ticket = Some(ticket);
                if let (Some(keys), Some(session)) =
                    (self.longterm_keys.as_ref(), self.session_pubkey())
                {
                    let pubkey = keys.public_key();
                    let proof = keys.sign_identity_bind(&session);
                    self.send(
                        host,
                        Message::LongTermIdentity(LongTermIdentity { pubkey, proof }),
                    );
                }
                let req = ManifestReq {
                    cache_digest: self.cache.digest(),
                    // 权威总是回完整清单，客户端按缓存算缺失集合。全量缓存列表随缓存增长只增不减，不往线上带。
                    have: Vec::new(),
                };
                let corr = self.send(host, Message::ManifestReq(req));
                self.pending_corr = Some(corr);
                self.state = PeerState::AwaitManifest;
                Ok(())
            }
            (PeerState::AwaitManifest, Message::ManifestResp(resp)) => {
                self.expect_corr(corr_id)?;
                self.on_manifest(host, resp);
                Ok(())
            }
            (PeerState::Fetching, Message::BlobChunk(chunk)) => {
                self.expect_corr(corr_id)?;
                self.on_chunk(host, chunk)
            }
            (PeerState::Fetching, Message::BlobReq(req)) => {
                self.serve_blob(host, corr_id, req);
                Ok(())
            }
            (PeerState::Fetching, Message::ChunkIndex(index)) => {
                self.expect_corr(corr_id)?;
                self.on_chunk_index(host, index)
            }
            (PeerState::Fetching, Message::ChunkData(data)) => self.on_chunk_data(host, data),
            (PeerState::Fetching, Message::PatchResp(resp)) => {
                self.on_patch_resp(host, resp);
                Ok(())
            }
            (PeerState::Fetching, Message::ResumeVerdict(verdict)) => {
                self.expect_resume_corr(corr_id)?;
                self.on_resume_verdict(&verdict);
                self.resume_verdict = Some(verdict);
                Ok(())
            }
            (PeerState::Fetching, Message::TickAck(ack)) => {
                self.on_tick_ack(ack);
                Ok(())
            }
            (PeerState::Fetching, Message::Grant(grant)) => {
                if let Some(grant) = self.accept_grant(grant) {
                    self.grant = Some(grant);
                    if self.current.is_none() && self.queue.is_empty() {
                        self.state = PeerState::Ready;
                        self.flush_deferred(host);
                    }
                }
                Ok(())
            }
            (PeerState::AwaitGrant, Message::Grant(grant)) => {
                // GRANT 是服务端主动发的，corr_id 可以是 0。
                if let Some(grant) = self.accept_grant(grant) {
                    self.grant = Some(grant);
                    self.state = PeerState::Ready;
                    self.flush_deferred(host);
                }
                Ok(())
            }
            (
                PeerState::AwaitManifest | PeerState::Fetching | PeerState::AwaitGrant,
                Message::CheckpointTips(tips),
            ) => {
                // 权威可能把检查点 tip 和 GRANT 一起发；进 Ready 后再拉 tree 并入库。
                let verified = self.verified_tips(tips.tips);
                let wanted = self.checkpoints.insert_tips(tips.region, &verified);
                self.deferred_graph.extend(wanted);
                Ok(())
            }
            (PeerState::Ready, Message::ManifestResp(resp)) => {
                if self.prefetch_corr == Some(corr_id) {
                    self.prefetch_corr = None;
                    self.on_prefetch_manifest(host, resp);
                }
                Ok(())
            }
            (PeerState::Ready, Message::Grant(grant)) => {
                if let Some(grant) = self.accept_grant(grant) {
                    self.grant = Some(grant);
                }
                Ok(())
            }
            (PeerState::Ready, Message::BlobChunk(chunk)) => {
                self.expect_corr(corr_id)?;
                self.on_chunk(host, chunk)
            }
            (PeerState::Ready, Message::BlobReq(req)) => {
                self.serve_blob(host, corr_id, req);
                Ok(())
            }
            (PeerState::Ready, Message::ChunkIndex(index)) => {
                self.expect_corr(corr_id)?;
                self.on_chunk_index(host, index)
            }
            (PeerState::Ready, Message::ChunkData(data)) => self.on_chunk_data(host, data),
            (PeerState::Ready, Message::PatchResp(resp)) => {
                self.on_patch_resp(host, resp);
                Ok(())
            }
            (PeerState::Ready, Message::ResumeVerdict(verdict)) => {
                self.expect_resume_corr(corr_id)?;
                self.on_resume_verdict(&verdict);
                self.resume_verdict = Some(verdict);
                Ok(())
            }
            (PeerState::Ready, Message::TickAck(ack)) => {
                self.on_tick_ack(ack);
                Ok(())
            }
            (PeerState::Ready, Message::CheckpointTips(tips)) => {
                let verified = self.verified_tips(tips.tips);
                let wanted = self.checkpoints.insert_tips(tips.region, &verified);
                self.want_graph(host, &wanted);
                self.retry_pending_deltas(host);
                Ok(())
            }
            (PeerState::Ready, Message::DivergenceReport(report)) => {
                let marks = self.checkpoints.marks(report.region, report.epoch);
                self.send(
                    host,
                    Message::CheckpointList(CheckpointList {
                        region: report.region,
                        epoch: report.epoch,
                        marks,
                    }),
                );
                Ok(())
            }
            (PeerState::Ready, Message::RollbackTo(rollback)) => {
                self.want_graph(host, &[rollback.blob]);
                self.rollback = Some(rollback);
                Ok(())
            }
            (PeerState::Ready, Message::StateDelta(delta)) => {
                self.on_state_delta(host, delta);
                Ok(())
            }
            (PeerState::Ready, Message::Revoke(revoke)) => {
                self.accept_revoke(revoke);
                Ok(())
            }
            (state, message) => Err(CoreError::WrongState {
                state,
                message: message.kind(),
            }),
        }
    }

    /// 检查新收到的 GRANT。任何一条租约的 epoch 比已知值旧，整条 GRANT 作废，避免旧消息把当前租约清掉；
    /// 全部有效时，新 GRANT 是完整的当前租约集合。
    fn accept_grant(&mut self, grant: Grant) -> Option<Grant> {
        let mut leases = Vec::with_capacity(grant.leases.len());
        let mut epochs = Vec::with_capacity(grant.leases.len());
        for lease in grant.leases {
            let known = self.lease_epochs.get(&lease.region).copied();
            let active = self
                .grant
                .as_ref()
                .and_then(|current| current.leases.iter().find(|l| l.region == lease.region))
                .map(|l| l.epoch);
            let valid = match known {
                None => true,
                Some(known) => lease.epoch == active.unwrap_or(0) || lease.epoch > known,
            };
            if !valid {
                return None;
            }
            epochs.push((lease.region, lease.epoch.max(known.unwrap_or(0))));
            leases.push(lease);
        }
        for (region, epoch) in epochs {
            self.lease_epochs.insert(region, epoch);
        }
        // 新 GRANT 是完整的当前租约集合：不在其中的待确认操作与序号一并清掉。
        self.tick_pending.retain(|request| {
            leases
                .iter()
                .any(|lease| lease.region == request.region && lease.epoch == request.epoch)
        });
        self.tick_next.retain(|(region, epoch), _| {
            leases
                .iter()
                .any(|lease| lease.region == *region && lease.epoch == *epoch)
        });
        Some(Grant {
            leases,
            subscribe_only: grant.subscribe_only,
            tick_budget_ms: grant.tick_budget_ms,
        })
    }

    fn accept_revoke(&mut self, revoke: Revoke) {
        let known = self.lease_epochs.get(&revoke.region).copied().unwrap_or(0);
        if revoke.epoch < known {
            return;
        }
        self.lease_epochs.insert(revoke.region, revoke.epoch);
        self.tick_pending
            .retain(|request| request.region != revoke.region || request.epoch >= revoke.epoch);
        if let Some(grant) = self.grant.as_mut() {
            grant.leases.retain(|lease| lease.region != revoke.region);
        }
    }

    /// 区块粒度的状态增量。没有基线就先从同 epoch/tick 的检查点 tree 建表。
    fn on_state_delta(&mut self, host: &mut impl Host, delta: StateDelta) {
        if self.try_apply_state_delta(host, &delta) {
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

    /// 应用一条区块增量。返回 `false` 表示该 epoch/tick 的检查点 tree 还没到，可等 tree 后重试。
    fn try_apply_state_delta(&mut self, host: &mut impl Host, delta: &StateDelta) -> bool {
        // 区域 epoch 变了：旧表接不上新所有者的增量，丢掉等新 epoch 的检查点重建。
        // 迟到的旧 epoch 增量不能把新表换回去。
        if let Some(state) = self.regions.get(&delta.region) {
            if delta.epoch < state.epoch() {
                return true;
            }
            if delta.epoch > state.epoch() {
                self.regions.remove(&delta.region);
            }
        }
        if !self.regions.contains_key(&delta.region) {
            let Some(entries) = self
                .checkpoints
                .state_at(delta.region, delta.epoch, delta.from_tick)
                .map(<[_]>::to_vec)
            else {
                return false;
            };
            self.regions.insert(
                delta.region,
                RegionState::from_entries(delta.region, delta.epoch, delta.from_tick, &entries),
            );
        }
        // 应用前记下同一区块的旧快照，作为补丁的基线。
        let mut bases: Vec<(BlobId, BlobId)> = Vec::new();
        if self.use_patches()
            && let Some(state) = self.regions.get(&delta.region)
        {
            for change in &delta.changes {
                if let Some(old) = state.chunk(change.chunk)
                    && old.blob != change.blob
                {
                    bases.push((change.blob, old.blob));
                }
            }
        }
        let Some(region) = self.regions.get_mut(&delta.region) else {
            return true;
        };
        let Ok(blobs) = region.apply_delta(delta) else {
            return true;
        };
        let mut fetch = Vec::new();
        for blob in blobs {
            if self.cache.contains(&blob) {
                continue;
            }
            let base = bases
                .iter()
                .find(|(target, _)| *target == blob)
                .map(|(_, base)| *base);
            if let Some(base) = base
                && self.cache.contains(&base)
                && self.request_patch(host, base, blob)
            {
                continue;
            }
            fetch.push(blob);
        }
        self.want(host, &fetch);
        true
    }

    /// 检查点 tree 到达后，把挂起的增量按顺序接上。
    fn retry_pending_deltas(&mut self, host: &mut impl Host) {
        let mut index = 0;
        while index < self.pending_deltas.len() {
            let delta = self.pending_deltas[index].clone();
            if self.try_apply_state_delta(host, &delta) {
                self.pending_deltas.remove(index);
            } else {
                index += 1;
            }
        }
    }

    fn use_patches(&self) -> bool {
        self.config.caps.contains(CapabilityBitmap::PATCH)
            && self.server_caps.contains(CapabilityBitmap::PATCH)
    }

    /// 向对端要一份从 `base` 到 `blob` 的补丁；同一目标已在等应答时不重发。
    fn request_patch(&mut self, host: &mut impl Host, base: BlobId, blob: BlobId) -> bool {
        if !self.use_patches() || self.pending_patches.contains_key(&blob) {
            return false;
        }
        self.send(host, Message::PatchReq(PatchReq { base, blob }));
        self.pending_patches.insert(blob, base);
        true
    }

    fn on_patch_resp(&mut self, host: &mut impl Host, resp: PatchResp) {
        let Some(base) = self.pending_patches.remove(&resp.blob) else {
            return;
        };
        let target = resp.blob;
        if resp.base != base {
            self.fallback_want(host, target);
            return;
        }
        if self.cache.contains(&target) {
            return;
        }
        let applied = resp.patch.and_then(|patch| {
            if patch.base.0 != base.0 || patch.blob.0 != target.0 {
                return None;
            }
            let base_bytes = host.cache_read(base);
            if base_bytes.is_empty() {
                return None;
            }
            patch.apply(&base_bytes).ok()
        });
        if let Some(data) = applied
            && self.cache.insert(target, target.0, &data).is_ok()
        {
            host.cache_store(target, &data);
            let wanted = self.ingest_checked(target, &data);
            self.want(host, &wanted);
            return;
        }
        self.fallback_want(host, target);
    }

    /// 补丁拿不到或套用失败时改走整块拉取。
    fn fallback_want(&mut self, host: &mut impl Host, blob: BlobId) {
        if self.state == PeerState::Ready {
            self.want(host, &[blob]);
            return;
        }
        if self.cache.contains(&blob) || self.expected.contains_key(&blob) {
            return;
        }
        self.expected.insert(
            blob,
            Expected {
                hash: blob.0,
                size: None,
            },
        );
        self.queue.push_back(blob);
    }

    /// 清单里每个条目的签名都要能用权威公钥验过；没有权威公钥时清单不可信。
    fn manifest_signed(&self, resp: &ManifestResp) -> bool {
        let Some(authority) = self.authority_pubkey else {
            return false;
        };
        let logic = resp.logic.iter().all(|entry| {
            verify_signature(
                &authority,
                &entry.signing_bytes(ManifestKind::Logic),
                &entry.sig.0,
            )
        });
        let assets = resp.assets.iter().all(|entry| {
            verify_signature(
                &authority,
                &entry.signing_bytes(ManifestKind::Asset),
                &entry.sig.0,
            )
        });
        let data = resp.data.iter().all(|entry| {
            verify_signature(
                &authority,
                &entry.signing_bytes(ManifestKind::Data),
                &entry.sig.0,
            )
        });
        logic
            && assets
            && data
            && verify_signature(&authority, &resp.signing_bytes(), &resp.sig.0)
    }

    fn on_manifest(&mut self, host: &mut impl Host, resp: ManifestResp) {
        self.prefetch_corr = None;
        self.prefetched.clear();
        if !self.manifest_signed(&resp) {
            self.state = PeerState::Failed;
            return;
        }
        // 服务端已经删掉的内容，本地缓存跟着回收。
        let mut removed_cached = false;
        for blob in &resp.removed {
            if self.cache.remove(blob) {
                host.cache_remove(*blob);
                removed_cached = true;
            }
        }
        if removed_cached {
            host.chunk_prune();
        }
        self.expected.clear();
        for entry in &resp.logic {
            self.expected.insert(
                entry.blob,
                Expected {
                    hash: entry.hash,
                    size: None,
                },
            );
        }
        for entry in resp.assets.iter().chain(resp.data.iter()) {
            self.expected.insert(
                entry.blob,
                Expected {
                    hash: entry.hash,
                    size: Some(entry.size),
                },
            );
        }
        self.queue = self.cache.missing(&resp).into();
        self.fetch_total = 0;
        self.fetch_done = 0;
        self.fetch_known = true;
        for blob in &self.queue {
            match self.expected.get(blob).and_then(|entry| entry.size) {
                Some(size) => self.fetch_total += u64::from(size),
                None => self.fetch_known = false,
            }
        }
        self.manifest = Some(resp);
        if let Some(blob) = self.queue.pop_front() {
            self.begin_blob(host, blob);
            self.state = PeerState::Fetching;
        } else {
            self.state = PeerState::AwaitGrant;
        }
    }

    /// Ready 里再收到的清单是预取用：验签后把当前缓存里没有的资产与数据对象拉进来，
    /// 不改当前会话的清单、不换状态，也不处理 `removed`；下次进服时这些对象已在缓存里。
    fn on_prefetch_manifest(&mut self, host: &mut impl Host, resp: ManifestResp) {
        if !self.manifest_signed(&resp) {
            return;
        }
        let mut added = false;
        for entry in resp.assets.iter().chain(resp.data.iter()) {
            if self.cache.contains(&entry.blob) || self.expected.contains_key(&entry.blob) {
                continue;
            }
            self.expected.insert(
                entry.blob,
                Expected {
                    hash: entry.hash,
                    size: Some(entry.size),
                },
            );
            if !self.prefetched.contains(&entry.blob) {
                self.prefetched.push(entry.blob);
            }
            self.queue.push_back(entry.blob);
            added = true;
        }
        if added && self.current.is_none() {
            if let Some(blob) = self.queue.pop_front() {
                self.begin_blob(host, blob);
            }
        }
    }

    fn send(&mut self, host: &mut impl Host, message: Message) -> u32 {
        self.next_corr += 1;
        let corr = self.next_corr;
        host.send(Channel::Control, corr, message);
        corr
    }

    fn expect_corr(&mut self, got: u32) -> Result<(), CoreError> {
        match self.pending_corr.take() {
            Some(expected) if expected == got => Ok(()),
            Some(expected) => Err(CoreError::Correlation { expected, got }),
            None => Err(CoreError::NoPendingRequest),
        }
    }

    fn expect_resume_corr(&mut self, got: u32) -> Result<(), CoreError> {
        match self.resume_corr.take() {
            Some(expected) if expected == got => Ok(()),
            Some(expected) => Err(CoreError::Correlation { expected, got }),
            None => Err(CoreError::NoPendingRequest),
        }
    }

    /// 对端（权威）按内容地址来取本机缓存里的 blob。只有整块拉取，不提供分块清单与补丁。
    /// 没有这个 blob 或校验不过时回一个空片，让对方放弃这次拉取。
    fn serve_blob(&mut self, host: &mut impl Host, corr_id: u32, req: BlobReq) {
        let data = host.cache_read(req.blob);
        let offset = req.offset as usize;
        let (payload, last) = if data.is_empty() || offset >= data.len() {
            (Vec::new(), true)
        } else {
            let end = offset.saturating_add(req.len as usize).min(data.len());
            (data[offset..end].to_vec(), end >= data.len())
        };
        host.send(
            Channel::Control,
            corr_id,
            Message::BlobChunk(BlobChunk {
                blob: req.blob,
                offset: req.offset,
                data: payload,
                last,
            }),
        );
    }

    fn begin_blob(&mut self, host: &mut impl Host, blob: BlobId) {
        self.current = Some(blob);
        self.offset = 0;
        self.part.clear();
        self.chunk_list = None;
        self.chunk_parts.clear();
        self.chunk_waiting.clear();
        if self.use_chunks() {
            let corr = self.send(host, Message::ChunkIndexReq(ChunkIndexReq { blob }));
            self.pending_corr = Some(corr);
            return;
        }
        self.begin_legacy(host, blob);
    }

    fn use_chunks(&self) -> bool {
        self.config.caps.contains(CapabilityBitmap::CHUNK)
            && self.server_caps.contains(CapabilityBitmap::CHUNK)
            && !self.chunk_failed
    }

    /// 整块拉取，从 offset 0 开始。分块路径不顺时也退到这里。
    fn begin_legacy(&mut self, host: &mut impl Host, blob: BlobId) {
        self.offset = 0;
        self.part.clear();
        let corr = self.send(
            host,
            Message::BlobReq(BlobReq {
                blob,
                offset: 0,
                len: FETCH_CHUNK_LEN,
            }),
        );
        self.pending_corr = Some(corr);
    }

    fn on_chunk(&mut self, host: &mut impl Host, chunk: BlobChunk) -> Result<(), CoreError> {
        let Some(current) = self.current else {
            return Err(CoreError::UnexpectedData);
        };
        if chunk.blob != current || chunk.offset != self.offset {
            return Err(CoreError::UnexpectedData);
        }
        if chunk.data.is_empty() {
            self.abandon_blob(host, current);
            return Ok(());
        }
        self.offset += chunk.data.len() as u32;
        self.part.extend_from_slice(&chunk.data);
        if !chunk.last {
            let corr = self.send(
                host,
                Message::BlobReq(BlobReq {
                    blob: current,
                    offset: self.offset,
                    len: FETCH_CHUNK_LEN,
                }),
            );
            self.pending_corr = Some(corr);
            return Ok(());
        }
        let data = std::mem::take(&mut self.part);
        self.finish_blob(host, current, data)
    }

    /// 对端给不出这个对象：不再等待它，清掉这次拉取并继续队列。
    fn abandon_blob(&mut self, host: &mut impl Host, current: BlobId) {
        self.expected.remove(&current);
        self.current = None;
        self.offset = 0;
        self.part.clear();
        self.chunk_list = None;
        self.chunk_parts.clear();
        self.chunk_waiting.clear();
        if let Some(next) = self.queue.pop_front() {
            self.begin_blob(host, next);
        } else if self.grant.is_some() {
            self.state = PeerState::Ready;
        } else {
            self.state = PeerState::AwaitGrant;
        }
        if self.state == PeerState::Ready {
            self.flush_deferred(host);
        }
    }

    fn finish_blob(
        &mut self,
        host: &mut impl Host,
        current: BlobId,
        data: Vec<u8>,
    ) -> Result<(), CoreError> {
        let Some(expected) = self.expected.get(&current).copied() else {
            self.state = PeerState::Failed;
            return Err(CoreError::UnexpectedData);
        };
        if let Some(size) = expected.size {
            if data.len() != size as usize {
                self.state = PeerState::Failed;
                return Err(CoreError::SizeMismatch {
                    blob: current,
                    expected: size as usize,
                    actual: data.len(),
                });
            }
        }
        if self.cache.insert(current, expected.hash, &data).is_err() {
            self.state = PeerState::Failed;
            return Err(CoreError::HashMismatch { blob: current });
        }
        if let Some(size) = expected.size {
            self.fetch_done += u64::from(size);
        }
        self.expected.remove(&current);
        host.cache_store(current, &data);
        self.current = None;
        self.offset = 0;
        self.chunk_list = None;
        self.chunk_parts.clear();
        self.chunk_waiting.clear();
        if let Some(next) = self.queue.pop_front() {
            self.begin_blob(host, next);
        } else if self.grant.is_some() {
            self.state = PeerState::Ready;
        } else {
            self.state = PeerState::AwaitGrant;
        }
        let wanted = self.ingest_checked(current, &data);
        self.want_graph(host, &wanted);
        self.retry_pending_deltas(host);
        if self.state == PeerState::Ready {
            self.flush_deferred(host);
        }
        Ok(())
    }

    fn on_chunk_index(&mut self, host: &mut impl Host, index: ChunkIndex) -> Result<(), CoreError> {
        let Some(current) = self.current else {
            return Err(CoreError::UnexpectedData);
        };
        if index.blob != current {
            return Err(CoreError::UnexpectedData);
        }
        let declared = self.expected.get(&current).and_then(|entry| entry.size);
        if index.total_len == 0 && index.chunks.is_empty() && declared != Some(0) {
            // 对端给不出这个对象：放弃这次拉取，继续后面的队列。
            self.abandon_blob(host, current);
            return Ok(());
        }
        if let Some(size) = declared
            && index.total_len != u64::from(size)
        {
            self.chunk_failed = true;
            self.begin_legacy(host, current);
            return Ok(());
        }
        let list = ChunkList {
            total_len: index.total_len,
            chunks: index.chunks,
        };
        let missing: Vec<BlobId> = list
            .chunks
            .iter()
            .copied()
            .filter(|chunk| !host.chunk_has(*chunk))
            .collect();
        self.chunk_list = Some(list);
        if missing.is_empty() {
            return self.assemble_chunks(host);
        }
        self.chunk_waiting = missing.clone();
        self.send(host, Message::ChunkReq(ChunkReq { blob: current, chunks: missing }));
        Ok(())
    }

    fn on_chunk_data(&mut self, host: &mut impl Host, data: ChunkData) -> Result<(), CoreError> {
        let Some(current) = self.current else {
            return Err(CoreError::UnexpectedData);
        };
        if data.blob != current {
            return Err(CoreError::UnexpectedData);
        }
        let known = self
            .chunk_list
            .as_ref()
            .is_some_and(|list| list.chunks.contains(&data.chunk));
        if !known {
            return Err(CoreError::UnexpectedData);
        }
        // 空数据或哈希不符说明对端给不出这个分块，这一轮改走整块拉取。
        if data.data.is_empty() || crate::cache::sha256(&data.data) != data.chunk.0 {
            self.fallback_to_legacy(host, current);
            return Ok(());
        }
        if let Some(position) = self
            .chunk_waiting
            .iter()
            .position(|chunk| *chunk == data.chunk)
        {
            self.chunk_waiting.swap_remove(position);
        }
        self.chunk_parts.insert(data.chunk, data.data);
        if self.chunk_waiting.is_empty() {
            return self.assemble_chunks(host);
        }
        Ok(())
    }

    fn assemble_chunks(&mut self, host: &mut impl Host) -> Result<(), CoreError> {
        let Some(current) = self.current else {
            return Err(CoreError::UnexpectedData);
        };
        let Some(list) = self.chunk_list.take() else {
            return Err(CoreError::UnexpectedData);
        };
        let mut parts: Vec<Vec<u8>> = Vec::with_capacity(list.chunks.len());
        for id in &list.chunks {
            let data = match self.chunk_parts.remove(id) {
                Some(data) => data,
                None => host.chunk_load(*id),
            };
            if data.is_empty() || crate::cache::sha256(&data) != id.0 {
                self.fallback_to_legacy(host, current);
                return Ok(());
            }
            host.chunk_store(*id, &data);
            parts.push(data);
        }
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        let Ok(data) = reassemble(&refs, &list) else {
            self.fallback_to_legacy(host, current);
            return Ok(());
        };
        self.finish_blob(host, current, data)
    }

    fn fallback_to_legacy(&mut self, host: &mut impl Host, blob: BlobId) {
        self.chunk_failed = true;
        self.chunk_list = None;
        self.chunk_parts.clear();
        self.chunk_waiting.clear();
        self.begin_legacy(host, blob);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use radionoise_wire::messages::{
        BlobEntry, HelloAck, IdentityList, LogicEntry, PeerList, PlayerIdentity, PlayerId, Signature,
    };

    use crate::cache::sha256;
    use crate::mock::MockHost;
    use crate::ticket::{SessionKeys, sign_ticket};

    const DATA: [u8; 3] = [1, 2, 3];

    fn config() -> PeerConfig {
        PeerConfig {
            world_format_version: 26,
            platform: Platform {
                os: "linux".into(),
                arch: "x86_64".into(),
            },
            caps: CapabilityBitmap::HOST.union(CapabilityBitmap::SEED),
            local_metrics: LocalMetrics {
                cpu_cores: 8,
                mem_mb: 16384,
                uplink_kbps: 50000,
                nat_type: radionoise_wire::messages::NatType::Open,
            },
            longterm_seed: None,
            expected_authority: None,
        }
    }

    /// MockHost 的随机是 `0, 1, 2, ...`，会话密钥种子固定，测试里按同样的字节算公钥。
    fn session_pubkey() -> [u8; 32] {
        let mut seed = [0u8; 32];
        for (index, byte) in seed.iter_mut().enumerate() {
            *byte = index as u8;
        }
        SessionKeys::from_seed(seed).public_key()
    }

    fn authority_keys() -> SessionKeys {
        SessionKeys::from_seed([0xA5; 32])
    }

    fn ack(accepted: bool) -> Message {
        let keys = authority_keys();
        let mut ticket = SessionTicket {
            uuid: radionoise_wire::messages::PlayerId([1; 16]),
            room_id: radionoise_wire::messages::RoomId([2; 16]),
            epoch: 1,
            session_pubkey: session_pubkey(),
            expires_at: 100,
            caps: CapabilityBitmap::HOST,
            sig: Signature([4; 64]),
        };
        sign_ticket(&keys, &mut ticket);
        Message::HelloAck(HelloAck {
            accepted,
            reject_reason: if accepted {
                None
            } else {
                Some(RejectReason::ProtocolMismatch)
            },
            session_ticket: ticket,
            pinned_score_rule: [5; 32],
            server_caps: CapabilityBitmap::HOST.union(CapabilityBitmap::RELAY),
            tick_rate: 20,
            authority_pubkey: keys.public_key(),
        })
    }

    fn config_with_longterm(seed: [u8; 32]) -> PeerConfig {
        let mut config = config();
        config.longterm_seed = Some(seed);
        config
    }

    fn ready_with_longterm(seed: [u8; 32]) -> (PeerCore, MockHost) {
        let mut core = PeerCore::new(config_with_longterm(seed), ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        core.handle(&mut host, 1, ack(true)).unwrap();
        // 绑定长期身份会多占一个 corr，ManifestReq 的 corr 从实际发出的那条里取。
        let manifest_corr = host
            .take_sent()
            .into_iter()
            .find_map(|(_, corr, message)| match message {
                Message::ManifestReq(_) => Some(corr),
                _ => None,
            })
            .expect("manifest request");
        core.handle(
            &mut host,
            manifest_corr,
            empty_manifest(),
        )
        .unwrap();
        core.handle(&mut host, 0, grant()).unwrap();
        assert_eq!(core.state(), PeerState::Ready);
        host.take_sent();
        (core, host)
    }

    /// 用一把测试长期身份给检查点补上作者公钥与签名。
    fn signed(mut checkpoint: Checkpoint, seed: [u8; 32]) -> Checkpoint {
        let keys = SessionKeys::from_seed(seed);
        checkpoint.author_pubkey = keys.public_key();
        checkpoint.sig = keys.sign_checkpoint(&checkpoint);
        checkpoint
    }

    /// 用测试权威密钥给清单条目签名。
    fn sign_manifest(mut resp: ManifestResp, keys: &SessionKeys) -> Message {
        for entry in &mut resp.logic {
            entry.sig = Signature(keys.sign(&entry.signing_bytes(ManifestKind::Logic)));
        }
        for entry in &mut resp.assets {
            entry.sig = Signature(keys.sign(&entry.signing_bytes(ManifestKind::Asset)));
        }
        for entry in &mut resp.data {
            entry.sig = Signature(keys.sign(&entry.signing_bytes(ManifestKind::Data)));
        }
        resp.sig = Signature(keys.sign(&resp.signing_bytes()));
        Message::ManifestResp(resp)
    }

    /// 空清单也用测试权威密钥签整份清单。
    fn empty_manifest() -> Message {
        sign_manifest(
            ManifestResp {
                logic: Vec::new(),
                assets: Vec::new(),
                data: Vec::new(),
                removed: Vec::new(),
                sig: Signature([0; 64]),
            },
            &authority_keys(),
        )
    }

    fn manifest() -> Message {
        sign_manifest(
            ManifestResp {
                logic: vec![LogicEntry {
                    logic_id: "radionoise:core".into(),
                    blob: BlobId([1; 32]),
                    abi: 1,
                    hash: sha256(&DATA),
                    sig: Signature([0; 64]),
                }],
                assets: vec![BlobEntry {
                    blob: BlobId([2; 32]),
                    size: DATA.len() as u32,
                    hash: sha256(&DATA),
                    sig: Signature([0; 64]),
                }],
                data: Vec::new(),
                removed: vec![BlobId([9; 32])],
                sig: Signature([0; 64]),
            },
            &authority_keys(),
        )
    }

    fn chunk(blob: u8, offset: u32, data: &[u8], last: bool) -> Message {
        Message::BlobChunk(BlobChunk {
            blob: BlobId([blob; 32]),
            offset,
            data: data.to_vec(),
            last,
        })
    }

    fn grant() -> Message {
        Message::Grant(Grant {
            leases: Vec::new(),
            subscribe_only: Vec::new(),
            tick_budget_ms: 50,
        })
    }

    #[test]
    fn cached_checkpoint_tree_is_ingested_for_tips() {
        let region = RegionKey { x: 0, z: 0 };
        let chunk_data = b"chunk-snapshot".to_vec();
        let chunk_blob = BlobId(sha256(&chunk_data));
        let tree = radionoise_wire::checkpoint::Tree {
            region,
            chunks: vec![radionoise_wire::checkpoint::TreeEntry {
                chunk: ChunkPos { x: 0, z: 0 },
                blob: chunk_blob,
                state: [1; 32],
            }],
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        let checkpoint = signed(Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [5; 32],
            created_ms: 0,
            author: radionoise_wire::messages::PlayerId([1; 16]),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        }, [0x51; 32]);
        let checkpoint_id = checkpoint.id().unwrap();
        let mut core = PeerCore::new(config(), ContentCache::new());
        core.state = PeerState::Ready;
        let mut host = MockHost::default();
        host.seed_cache(tree_id, tree_bytes);
        host.seed_cache(chunk_blob, chunk_data);
        core.preload(&mut host);

        core.handle(
            &mut host,
            0,
            Message::CheckpointTips(CheckpointTips {
                region,
                tips: vec![checkpoint],
            }),
        )
        .unwrap();
        assert!(core.checkpoints().tree_entries(tree_id).is_some());
        assert_eq!(
            core.checkpoints().state_at(region, 1, 40).map(<[_]>::len),
            Some(1)
        );
        assert!(
            host.take_sent().is_empty(),
            "缓存里已有的 tree 与区块快照不应再请求"
        );
        let pinned = core.pinned_content();
        assert!(pinned.contains(&tree_id));
        assert!(pinned.contains(&chunk_blob));
        assert!(pinned.contains(&checkpoint_id));
    }

    #[test]
    fn cached_tree_still_requests_missing_chunk_snapshots() {
        let region = RegionKey { x: 0, z: 0 };
        let chunk_data = b"chunk-snapshot".to_vec();
        let chunk_blob = BlobId(sha256(&chunk_data));
        let tree = radionoise_wire::checkpoint::Tree {
            region,
            chunks: vec![radionoise_wire::checkpoint::TreeEntry {
                chunk: ChunkPos { x: 0, z: 0 },
                blob: chunk_blob,
                state: [1; 32],
            }],
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        let checkpoint = signed(Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [5; 32],
            created_ms: 0,
            author: radionoise_wire::messages::PlayerId([1; 16]),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        }, [0x51; 32]);
        let mut core = PeerCore::new(config(), ContentCache::new());
        core.state = PeerState::Ready;
        let mut host = MockHost::default();
        host.seed_cache(tree_id, tree_bytes);
        core.preload(&mut host);

        core.handle(
            &mut host,
            0,
            Message::CheckpointTips(CheckpointTips {
                region,
                tips: vec![checkpoint],
            }),
        )
        .unwrap();
        assert!(core.checkpoints().tree_entries(tree_id).is_some());
        let sent = host.take_sent();
        assert!(sent.iter().all(|(_, _, message)| !matches!(
            message,
            Message::BlobReq(request) if request.blob == tree_id
        )));
        assert!(sent.iter().any(|(_, _, message)| matches!(
            message,
            Message::BlobReq(request) if request.blob == chunk_blob
        )));
    }

    #[test]
    fn cached_rollback_tree_is_ingested() {
        let region = RegionKey { x: 0, z: 0 };
        let chunk_data = b"chunk-snapshot".to_vec();
        let chunk_blob = BlobId(sha256(&chunk_data));
        let tree = radionoise_wire::checkpoint::Tree {
            region,
            chunks: vec![radionoise_wire::checkpoint::TreeEntry {
                chunk: ChunkPos { x: 0, z: 0 },
                blob: chunk_blob,
                state: [1; 32],
            }],
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        let mut core = PeerCore::new(config(), ContentCache::new());
        core.state = PeerState::Ready;
        let mut host = MockHost::default();
        host.seed_cache(tree_id, tree_bytes);
        host.seed_cache(chunk_blob, chunk_data);
        core.preload(&mut host);

        core.handle(
            &mut host,
            0,
            Message::RollbackTo(RollbackTo {
                region,
                epoch: 1,
                tick: 40,
                blob: tree_id,
            }),
        )
        .unwrap();
        assert!(core.checkpoints().tree_entries(tree_id).is_some());
        assert!(core.take_rollback().is_some());
        assert!(host.take_sent().is_empty());
    }

    #[test]
    fn tips_before_ready_are_ingested_after_grant() {
        let region = RegionKey { x: 0, z: 0 };
        let chunk_data = b"chunk-snapshot".to_vec();
        let chunk_blob = BlobId(sha256(&chunk_data));
        let tree = radionoise_wire::checkpoint::Tree {
            region,
            chunks: vec![radionoise_wire::checkpoint::TreeEntry {
                chunk: ChunkPos { x: 0, z: 0 },
                blob: chunk_blob,
                state: [1; 32],
            }],
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        let checkpoint = signed(Checkpoint {
            region,
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [5; 32],
            created_ms: 0,
            author: radionoise_wire::messages::PlayerId([1; 16]),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        }, [0x51; 32]);
        let mut core = PeerCore::new(config(), ContentCache::new());
        core.state = PeerState::AwaitGrant;
        let mut host = MockHost::default();
        host.seed_cache(tree_id, tree_bytes);
        host.seed_cache(chunk_blob, chunk_data);
        core.preload(&mut host);

        core.handle(
            &mut host,
            0,
            Message::CheckpointTips(CheckpointTips {
                region,
                tips: vec![checkpoint],
            }),
        )
        .unwrap();
        assert!(core.checkpoints().tree_entries(tree_id).is_none());
        assert!(host.take_sent().is_empty());

        core.handle(&mut host, 0, grant()).unwrap();
        assert_eq!(core.state(), PeerState::Ready);
        assert!(core.checkpoints().tree_entries(tree_id).is_some());
        assert!(host.take_sent().is_empty());
    }

    #[test]
    fn peer_rejects_checkpoints_with_unverifiable_author_keys() {
        let region = RegionKey { x: 0, z: 0 };
        let tree = radionoise_wire::checkpoint::Tree {
            region,
            chunks: Vec::new(),
        };
        let tree_id = tree.id().unwrap();
        let author = PlayerId([0x31; 16]);
        let victim = SessionKeys::from_seed([0x61; 32]);
        let mut core = PeerCore::new(config(), ContentCache::new());
        core.state = PeerState::Ready;
        let mut host = MockHost::default();
        let tip = |tick: u64| Checkpoint {
            region,
            epoch: 1,
            tick,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [0; 32],
            created_ms: 0,
            author,
            author_pubkey: victim.public_key(),
            sig: Signature([0; 64]),
        };
        let tips = |checkpoint: Checkpoint| {
            Message::CheckpointTips(CheckpointTips {
                region,
                tips: vec![checkpoint],
            })
        };

        // 没有签名的检查点进不了图。
        let unsigned = tip(40);
        let unsigned_id = unsigned.id().unwrap();
        core.handle(&mut host, 0, tips(unsigned)).unwrap();
        assert!(core.checkpoints().checkpoint(unsigned_id).is_none());
        assert_eq!(core.rejected_checkpoint_count(), 1);

        // 目录登记了这个玩家的长期公钥；拿别的密钥签名并改写内置公钥的检查点被拒。
        core.handle(
            &mut host,
            0,
            Message::PeerList(PeerList {
                peers: vec![PeerEntry {
                    player: author,
                    endpoints: vec!["10.0.0.3:25570".to_string()],
                    regions: Vec::new(),
                    caps: CapabilityBitmap::HOST,
                    session_pubkey: [0; 32],
                    long_term_pubkey: Some(victim.public_key()),
                }],
            }),
        )
        .unwrap();
        let attacker = SessionKeys::from_seed([0x62; 32]);
        let mut forged = tip(41);
        forged.author_pubkey = attacker.public_key();
        forged.sig = attacker.sign_checkpoint(&forged);
        let forged_id = forged.id().unwrap();
        core.handle(&mut host, 0, tips(forged)).unwrap();
        assert!(core.checkpoints().checkpoint(forged_id).is_none());
        assert_eq!(core.rejected_checkpoint_count(), 2);

        // 目录公钥一致且签名正确时才入图。
        let mut valid = tip(42);
        valid.sig = victim.sign_checkpoint(&valid);
        let valid_id = valid.id().unwrap();
        core.handle(&mut host, 0, tips(valid)).unwrap();
        assert!(core.checkpoints().checkpoint(valid_id).is_some());
        assert_eq!(core.rejected_checkpoint_count(), 2);
    }

    #[test]
    fn a_pinned_authority_key_must_match_the_hello_ack() {
        let mut pinned = config();
        pinned.expected_authority = Some(authority_keys().public_key());
        let mut core = PeerCore::new(pinned, ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        core.handle(&mut host, 1, ack(true)).unwrap();
        assert_eq!(core.state(), PeerState::AwaitManifest);

        // 固定的公钥与 HELLO_ACK 里的权威公钥不一致时握手被拒。
        let mut pinned = config();
        pinned.expected_authority = Some(SessionKeys::from_seed([0x11; 32]).public_key());
        let mut core = PeerCore::new(pinned, ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        core.handle(&mut host, 1, ack(true)).unwrap();
        assert_eq!(core.state(), PeerState::Rejected);
        assert_eq!(
            core.rejection(),
            Some(&Rejection::Refused(RejectReason::TicketInvalid))
        );
    }

    #[test]
    fn a_manifest_with_a_changed_removed_list_is_rejected() {
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        core.handle(&mut host, 1, ack(true)).unwrap();
        host.take_sent();
        let Message::ManifestResp(mut resp) = manifest() else {
            unreachable!();
        };
        // 清单签过名后改动 removed 列表，整份清单的签名就对不上。
        resp.removed.push(BlobId([7; 32]));
        core.handle(&mut host, 2, Message::ManifestResp(resp)).unwrap();
        assert_eq!(core.state(), PeerState::Failed);
        assert!(core.manifest().is_none());
    }

    #[test]
    fn a_manifest_with_a_bad_entry_signature_is_rejected() {
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        core.handle(&mut host, 1, ack(true)).unwrap();
        host.take_sent();
        let Message::ManifestResp(mut resp) = manifest() else {
            unreachable!();
        };
        // 改掉一个条目的哈希，签名就对不上了。
        resp.assets[0].hash[0] ^= 1;
        core.handle(&mut host, 2, Message::ManifestResp(resp)).unwrap();
        assert_eq!(core.state(), PeerState::Failed);
        assert!(core.manifest().is_none());
        assert!(host.take_sent().is_empty());
    }

    #[test]
    fn an_identity_list_binds_offline_authors() {
        let region = RegionKey { x: 0, z: 0 };
        let tree = radionoise_wire::checkpoint::Tree {
            region,
            chunks: Vec::new(),
        };
        let tree_id = tree.id().unwrap();
        let author = PlayerId([0x33; 16]);
        let victim = SessionKeys::from_seed([0x63; 32]);
        let attacker = SessionKeys::from_seed([0x64; 32]);
        let mut core = PeerCore::new(config(), ContentCache::new());
        core.state = PeerState::Ready;
        let mut host = MockHost::default();
        core.handle(
            &mut host,
            0,
            Message::IdentityList(IdentityList {
                identities: vec![PlayerIdentity {
                    player: author,
                    pubkey: victim.public_key(),
                }],
            }),
        )
        .unwrap();
        let tip = |tick: u64| Checkpoint {
            region,
            epoch: 1,
            tick,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [0; 32],
            created_ms: 0,
            author,
            author_pubkey: victim.public_key(),
            sig: Signature([0; 64]),
        };
        let tips = |checkpoint: Checkpoint| {
            Message::CheckpointTips(CheckpointTips {
                region,
                tips: vec![checkpoint],
            })
        };

        // 离线作者的登记公钥与检查点里的公钥不符：换钥伪造被拒。
        let mut forged = tip(40);
        forged.author_pubkey = attacker.public_key();
        forged.sig = attacker.sign_checkpoint(&forged);
        let forged_id = forged.id().unwrap();
        core.handle(&mut host, 0, tips(forged)).unwrap();
        assert!(core.checkpoints().checkpoint(forged_id).is_none());
        assert_eq!(core.rejected_checkpoint_count(), 1);

        // 登记公钥一致且签名正确才入图。
        let mut valid = tip(41);
        valid.sig = victim.sign_checkpoint(&valid);
        let valid_id = valid.id().unwrap();
        core.handle(&mut host, 0, tips(valid)).unwrap();
        assert!(core.checkpoints().checkpoint(valid_id).is_some());
        assert_eq!(core.rejected_checkpoint_count(), 1);
    }

    #[test]
    fn digests_report_count_deltas_between_reports() {
        let mut core = PeerCore::new(config(), ContentCache::new());
        let region = RegionKey { x: 0, z: 0 };
        core.state = PeerState::Ready;
        core.grant = Some(Grant {
            leases: vec![radionoise_wire::messages::Lease {
                region,
                owner_uuid: radionoise_wire::messages::PlayerId([1; 16]),
                epoch: 1,
                expires_at: 1000,
                tick_budget_ms: 50,
                subscribers: Vec::new(),
            }],
            subscribe_only: Vec::new(),
            tick_budget_ms: 50,
        });
        let mut host = MockHost::default();
        host.set_clock(0);
        host.set_state_hash(Some([5; 32]));
        host.set_digest_counts(region, (3, 1, 2, 4));

        core.game_tick = DIGEST_INTERVAL_TICKS - 1;
        core.on_tick(&mut host);
        let sent = host.take_sent();
        let Message::TickDigest(digest) = &sent[0].2 else {
            panic!("expected TickDigest");
        };
        assert_eq!(
            digest.counts,
            DigestCounts {
                blocks_changed: 3,
                entities: 1,
                fluid_ticks: 2,
                block_ticks: 4,
            }
        );

        // 下一个间隔只报新增的量。
        host.set_digest_counts(region, (8, 1, 5, 4));
        host.set_clock(10);
        core.game_tick = 2 * DIGEST_INTERVAL_TICKS - 1;
        core.on_tick(&mut host);
        let sent = host.take_sent();
        let Message::TickDigest(digest) = &sent[0].2 else {
            panic!("expected TickDigest");
        };
        assert_eq!(
            digest.counts,
            DigestCounts {
                blocks_changed: 5,
                entities: 0,
                fluid_ticks: 3,
                block_ticks: 0,
            }
        );

        // 宿主计数重置后按新的累计值报。
        host.set_digest_counts(region, (2, 0, 0, 0));
        core.game_tick = 3 * DIGEST_INTERVAL_TICKS - 1;
        core.on_tick(&mut host);
        let sent = host.take_sent();
        let Message::TickDigest(digest) = &sent[0].2 else {
            panic!("expected TickDigest");
        };
        assert_eq!(digest.counts.blocks_changed, 2);
        assert_eq!(digest.counts.entities, 0);
    }

    #[test]
    fn preload_takes_only_host_verified_ids() {
        let blob = BlobId(sha256(&DATA));
        let bad = BlobId([7; 32]);
        let mut host = MockHost::default();
        host.seed_cache(blob, DATA.to_vec());
        host.seed_cache(bad, vec![9, 9, 9]);

        let mut core = PeerCore::new(config(), ContentCache::new());
        core.preload(&mut host);

        assert!(core.cache().contains(&blob));
        assert!(!core.cache().contains(&bad));
        assert_eq!(host.cached().len(), 1);
    }

    #[test]
    fn expired_leases_are_not_reported() {
        let mut core = PeerCore::new(config(), ContentCache::new());
        let region = radionoise_wire::messages::RegionKey { x: 0, z: 0 };
        core.state = PeerState::Ready;
        core.grant = Some(Grant {
            leases: vec![radionoise_wire::messages::Lease {
                region,
                owner_uuid: radionoise_wire::messages::PlayerId([1; 16]),
                epoch: 1,
                expires_at: 5,
                tick_budget_ms: 50,
                subscribers: Vec::new(),
            }],
            subscribe_only: Vec::new(),
            tick_budget_ms: 50,
        });
        core.game_tick = DIGEST_INTERVAL_TICKS - 1;

        let mut host = MockHost::default();
        host.set_clock(0);
        core.on_tick(&mut host);
        assert!(matches!(
            host.take_sent().as_slice(),
            [(Channel::Control, 0, Message::TickDigest(_))]
        ));

        core.game_tick = 2 * DIGEST_INTERVAL_TICKS - 1;
        host.set_clock(4);
        core.on_tick(&mut host);
        assert!(host.take_sent().is_empty());
    }

    #[test]
    fn keepalive_is_sent_even_without_a_state_hash() {
        let mut core = PeerCore::new(config(), ContentCache::new());
        let region = radionoise_wire::messages::RegionKey { x: 0, z: 0 };
        core.state = PeerState::Ready;
        core.grant = Some(Grant {
            leases: vec![radionoise_wire::messages::Lease {
                region,
                owner_uuid: radionoise_wire::messages::PlayerId([1; 16]),
                epoch: 1,
                expires_at: 1000,
                tick_budget_ms: 50,
                subscribers: Vec::new(),
            }],
            subscribe_only: Vec::new(),
            tick_budget_ms: 50,
        });
        core.game_tick = KEEPALIVE_INTERVAL_TICKS - 1;

        let mut host = MockHost::default();
        host.set_clock(0);
        host.set_state_hash(None);
        core.on_tick(&mut host);
        assert!(matches!(
            host.take_sent().as_slice(),
            [(
                Channel::Control,
                0,
                Message::LeaseKeepalive(radionoise_wire::messages::LeaseKeepalive { region: r, epoch: 1 })
            )] if *r == region
        ));
    }

    #[test]
    fn asset_report_needs_ready() {
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        assert!(!core.report_assets(&mut host, true, String::new()));
        assert!(host.take_sent().is_empty());

        core.state = PeerState::Ready;
        let Message::ManifestResp(manifest) = manifest() else {
            unreachable!();
        };
        core.manifest = Some(manifest);
        assert!(core.report_assets(&mut host, false, "missing blob".into()));
        assert_eq!(
            host.take_sent(),
            vec![(
                Channel::Control,
                0,
                Message::AssetReport(AssetReport {
                    assets: vec![BlobId([2; 32])],
                    applied: false,
                    detail: "missing blob".into(),
                }),
            )]
        );
    }

    #[test]
    fn fetch_progress_counts_bytes_when_sizes_are_known() {
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        core.handle(&mut host, 1, ack(true)).unwrap();
        let Message::ManifestResp(mut resp) = manifest() else {
            unreachable!();
        };
        resp.logic.clear();
        resp.removed.clear();
        // 改过清单后重新签名，整份清单的签名才对得上。
        core.handle(&mut host, 2, sign_manifest(resp, &authority_keys()))
            .unwrap();
        assert_eq!(core.state(), PeerState::Fetching);
        assert_eq!(core.fetch_progress(), (0, DATA.len() as u64, true));

        core.handle(&mut host, 3, chunk(2, 0, &DATA[..1], false)).unwrap();
        assert_eq!(core.fetch_progress(), (1, DATA.len() as u64, true));
        core.handle(&mut host, 4, chunk(2, 1, &DATA[1..], true)).unwrap();
        assert_eq!(core.fetch_progress(), (DATA.len() as u64, DATA.len() as u64, true));

        // 逻辑 blob 没声明大小，总字节不完整。
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        core.handle(&mut host, 1, ack(true)).unwrap();
        core.handle(&mut host, 2, manifest()).unwrap();
        assert!(!core.fetch_progress().2);
    }

    #[test]
    fn a_ticket_that_does_not_match_the_handshake_is_refused() {
        let keys = authority_keys();
        // 合法签名，但票据里的会话公钥不是这次 HELLO 的那把。
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        assert!(core.start(&mut host));
        let corr = host.take_sent()[0].1;
        let mut ticket = SessionTicket {
            uuid: radionoise_wire::messages::PlayerId([1; 16]),
            room_id: radionoise_wire::messages::RoomId([2; 16]),
            epoch: 1,
            session_pubkey: [0; 32],
            expires_at: 100,
            caps: CapabilityBitmap::HOST,
            sig: Signature([0; 64]),
        };
        sign_ticket(&keys, &mut ticket);
        let ack = Message::HelloAck(HelloAck {
            accepted: true,
            reject_reason: None,
            session_ticket: ticket,
            pinned_score_rule: [5; 32],
            server_caps: CapabilityBitmap::HOST.union(CapabilityBitmap::RELAY),
            tick_rate: 20,
            authority_pubkey: keys.public_key(),
        });
        core.handle(&mut host, corr, ack).unwrap();
        assert_eq!(core.state(), PeerState::Rejected);
        assert_eq!(
            core.rejection(),
            Some(&Rejection::Refused(RejectReason::TicketInvalid))
        );

        // 会话公钥对得上，但签名是假的。
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        assert!(core.start(&mut host));
        let corr = host.take_sent()[0].1;
        let ticket = SessionTicket {
            uuid: radionoise_wire::messages::PlayerId([1; 16]),
            room_id: radionoise_wire::messages::RoomId([2; 16]),
            epoch: 1,
            session_pubkey: core.session_pubkey().unwrap(),
            expires_at: 100,
            caps: CapabilityBitmap::HOST,
            sig: Signature([0; 64]),
        };
        let ack = Message::HelloAck(HelloAck {
            accepted: true,
            reject_reason: None,
            session_ticket: ticket,
            pinned_score_rule: [5; 32],
            server_caps: CapabilityBitmap::HOST.union(CapabilityBitmap::RELAY),
            tick_rate: 20,
            authority_pubkey: keys.public_key(),
        });
        core.handle(&mut host, corr, ack).unwrap();
        assert_eq!(core.state(), PeerState::Rejected);
    }

    #[test]
    fn want_needs_ready() {
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        assert_eq!(core.want(&mut host, &[BlobId([3; 32])]), 0);
        assert!(host.take_sent().is_empty());
    }

    #[test]
    fn stale_grant_and_revoke_are_ignored() {
        let region = radionoise_wire::messages::RegionKey { x: 0, z: 0 };
        let current = radionoise_wire::messages::Lease {
            region,
            owner_uuid: radionoise_wire::messages::PlayerId([1; 16]),
            epoch: 2,
            expires_at: 1000,
            tick_budget_ms: 50,
            subscribers: Vec::new(),
        };
        let mut core = PeerCore::new(config(), ContentCache::new());
        core.state = PeerState::Ready;
        core.grant = Some(Grant {
            leases: vec![current.clone()],
            subscribe_only: Vec::new(),
            tick_budget_ms: 50,
        });
        core.lease_epochs.insert(region, 2);
        let mut host = MockHost::default();

        core.handle(
            &mut host,
            0,
            Message::Revoke(radionoise_wire::messages::Revoke { region, epoch: 1 }),
        )
        .unwrap();
        assert_eq!(core.grant().unwrap().leases.len(), 1);

        let stale = radionoise_wire::messages::Lease {
            epoch: 1,
            ..current.clone()
        };
        core.handle(
            &mut host,
            0,
            Message::Grant(Grant {
                leases: vec![stale],
                subscribe_only: Vec::new(),
                tick_budget_ms: 50,
            }),
        )
        .unwrap();
        assert_eq!(core.grant().unwrap().leases.len(), 1);

        core.handle(
            &mut host,
            0,
            Message::Revoke(radionoise_wire::messages::Revoke { region, epoch: 2 }),
        )
        .unwrap();
        assert!(core.grant().unwrap().leases.is_empty());
    }

    #[test]
    fn hello_flow_to_ready() {
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();

        assert!(core.start(&mut host));
        assert_eq!(core.state(), PeerState::AwaitHelloAck);
        let sent = host.take_sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, Channel::Control);
        match &sent[0].2 {
            Message::Hello(hello) => {
                assert_eq!(hello.protocol_version, radionoise_wire::PROTOCOL_VERSION);
                assert_eq!(hello.world_format_version, 26);
            }
            other => panic!("expected HELLO, got {other:?}"),
        }

        core.handle(&mut host, 1, ack(true)).unwrap();
        assert_eq!(core.state(), PeerState::AwaitManifest);
        match host.take_sent().as_slice() {
            [(Channel::Control, _, Message::ManifestReq(req))] => {
                assert!(req.have.is_empty());
            }
            other => panic!("expected MANIFEST_REQ, got {other:?}"),
        }

        core.handle(&mut host, 2, manifest()).unwrap();
        assert_eq!(core.state(), PeerState::Fetching);
        match host.take_sent().as_slice() {
            [(Channel::Control, _, Message::BlobReq(req))] => {
                assert_eq!(req.blob, BlobId([1; 32]));
                assert_eq!(req.offset, 0);
                assert_eq!(req.len, FETCH_CHUNK_LEN);
            }
            other => panic!("expected BLOB_REQ, got {other:?}"),
        }

        core.handle(&mut host, 3, chunk(1, 0, &[1, 2], false)).unwrap();
        match host.take_sent().as_slice() {
            [(Channel::Control, _, Message::BlobReq(req))] => {
                assert_eq!(req.blob, BlobId([1; 32]));
                assert_eq!(req.offset, 2);
            }
            other => panic!("expected continuation BLOB_REQ, got {other:?}"),
        }

        core.handle(&mut host, 4, chunk(1, 2, &[3], true)).unwrap();
        assert_eq!(core.state(), PeerState::Fetching);
        assert!(core.cache().contains(&BlobId([1; 32])));
        match host.take_sent().as_slice() {
            [(Channel::Control, _, Message::BlobReq(req))] => {
                assert_eq!(req.blob, BlobId([2; 32]));
                assert_eq!(req.offset, 0);
            }
            other => panic!("expected next blob BLOB_REQ, got {other:?}"),
        }

        core.handle(&mut host, 5, chunk(2, 0, &DATA, true)).unwrap();
        assert_eq!(core.state(), PeerState::AwaitGrant);
        assert!(host.take_sent().is_empty());
        assert!(core.cache().contains(&BlobId([2; 32])));

        core.handle(&mut host, 0, grant()).unwrap();
        assert_eq!(core.state(), PeerState::Ready);
        assert!(core.grant().is_some());
        assert!(core.ticket().is_some());
        assert!(core.manifest().is_some());
        assert!(core.rejection().is_none());
    }

    #[test]
    fn refused_hello_ends_rejected() {
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        host.take_sent();
        core.handle(&mut host, 1, ack(false)).unwrap();
        assert_eq!(core.state(), PeerState::Rejected);
        assert_eq!(
            core.rejection(),
            Some(&Rejection::Refused(RejectReason::ProtocolMismatch))
        );
        assert!(host.take_sent().is_empty());
    }

    #[test]
    fn cached_blobs_are_not_fetched_again() {
        let mut cache = ContentCache::new();
        cache
            .insert(BlobId([1; 32]), sha256(&DATA), &DATA)
            .unwrap();
        cache
            .insert(BlobId([2; 32]), sha256(&DATA), &DATA)
            .unwrap();
        let mut core = PeerCore::new(config(), cache);
        let mut host = MockHost::default();
        core.start(&mut host);
        host.take_sent();
        core.handle(&mut host, 1, ack(true)).unwrap();
        match host.take_sent().as_slice() {
            [(Channel::Control, _, Message::ManifestReq(req))] => {
                assert!(req.have.is_empty());
            }
            other => panic!("expected MANIFEST_REQ, got {other:?}"),
        }
        core.handle(&mut host, 2, manifest()).unwrap();
        assert_eq!(core.state(), PeerState::AwaitGrant);
        assert!(host.take_sent().is_empty());
    }

    #[test]
    fn tampered_chunk_is_not_stored() {
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        core.handle(&mut host, 1, ack(true)).unwrap();
        core.handle(&mut host, 2, manifest()).unwrap();
        let err = core.handle(&mut host, 3, chunk(1, 0, &[9, 9, 9], true)).unwrap_err();
        assert_eq!(err, CoreError::HashMismatch { blob: BlobId([1; 32]) });
        assert_eq!(core.state(), PeerState::Failed);
        assert!(!core.cache().contains(&BlobId([1; 32])));
    }

    #[test]
    fn removed_blobs_are_gced_on_manifest() {
        let mut cache = ContentCache::new();
        cache
            .insert(BlobId([9; 32]), sha256(&DATA), &DATA)
            .unwrap();
        let mut core = PeerCore::new(config(), cache);
        let mut host = MockHost::default();
        core.start(&mut host);
        core.handle(&mut host, 1, ack(true)).unwrap();
        core.handle(&mut host, 2, manifest()).unwrap();
        assert!(!core.cache().contains(&BlobId([9; 32])));
    }

    #[test]
    fn wrong_correlation_is_rejected() {
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        let err = core.handle(&mut host, 99, ack(true)).unwrap_err();
        assert_eq!(err, CoreError::Correlation { expected: 1, got: 99 });
    }

    #[test]
    fn unexpected_message_is_rejected() {
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        let err = core.handle(&mut host, 1, manifest()).unwrap_err();
        assert_eq!(
            err,
            CoreError::WrongState {
                state: PeerState::AwaitHelloAck,
                message: MessageType::ManifestResp
            }
        );
    }

    #[test]
    fn out_of_order_chunk_is_rejected() {
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        core.handle(&mut host, 1, ack(true)).unwrap();
        core.handle(&mut host, 2, manifest()).unwrap();
        let err = core.handle(&mut host, 3, chunk(1, 5, &[1], false)).unwrap_err();
        assert_eq!(err, CoreError::UnexpectedData);
    }

    #[test]
    fn chunk_fetch_falls_back_to_whole_blob() {
        use radionoise_wire::chunking::{Chunking, chunk_list};

        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let blob = BlobId([0x55; 32]);
        let list = chunk_list(&data, Chunking::DEFAULT);
        let mut host = MockHost::default();
        let mut config = config();
        config.caps = config.caps.union(CapabilityBitmap::CHUNK);
        let mut core = PeerCore::new(config, ContentCache::new());
        core.server_caps = CapabilityBitmap::CHUNK;
        core.state = PeerState::Ready;
        core.expected.insert(
            blob,
            Expected {
                hash: sha256(&data),
                size: Some(data.len() as u32),
            },
        );
        core.begin_blob(&mut host, blob);
        let sent = host.take_sent();
        assert_eq!(sent.len(), 1);
        assert!(matches!(
            &sent[0].2,
            Message::ChunkIndexReq(req) if req.blob == blob
        ));

        core.handle(
            &mut host,
            sent[0].1,
            Message::ChunkIndex(ChunkIndex {
                blob,
                total_len: list.total_len,
                chunks: list.chunks.clone(),
            }),
        )
        .unwrap();
        let sent = host.take_sent();
        let request = sent
            .iter()
            .find_map(|(_, _, message)| match message {
                Message::ChunkReq(req) => Some(req.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!(request.blob, blob);
        assert_eq!(request.chunks, list.chunks);

        // 第一个分块拿不到数据：这一轮退回整块拉取。
        core.handle(
            &mut host,
            0,
            Message::ChunkData(ChunkData {
                blob,
                chunk: list.chunks[0],
                data: Vec::new(),
            }),
        )
        .unwrap();
        let sent = host.take_sent();
        let (corr, request) = sent
            .iter()
            .find_map(|(_, corr, message)| match message {
                Message::BlobReq(req) => Some((*corr, req.clone())),
                _ => None,
            })
            .unwrap();
        assert_eq!(request.blob, blob);
        assert_eq!(request.offset, 0);
        assert!(core.chunk_failed);

        core.handle(
            &mut host,
            corr,
            Message::BlobChunk(BlobChunk {
                blob,
                offset: 0,
                data: data.clone(),
                last: true,
            }),
        )
        .unwrap();
        assert!(core.cache().contains(&blob));
    }

    #[test]
    fn resume_waits_for_ready_and_stores_the_verdict() {
        use radionoise_wire::messages::{ManifestResp, ResumeDecision, ResumeRange, ResumeVerdict};

        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        assert!(!core.resume(&mut host, 1, Vec::new()));
        core.start(&mut host);
        core.handle(&mut host, 1, ack(true)).unwrap();
        core.handle(
            &mut host,
            2,
            empty_manifest(),
        )
        .unwrap();
        core.handle(&mut host, 0, grant()).unwrap();
        assert_eq!(core.state(), PeerState::Ready);
        host.take_sent();

        let range = ResumeRange {
            region: RegionKey { x: 0, z: 0 },
            epoch: 1,
            from_seq: 1,
            to_seq: 3,
        };
        assert!(core.resume(&mut host, 1, vec![range]));
        let sent = host.take_sent();
        assert_eq!(sent.len(), 1);
        let (corr, begin) = match &sent[0].2 {
            Message::ResumeBegin(begin) => (sent[0].1, begin.clone()),
            other => panic!("expected ResumeBegin, got {other:?}"),
        };
        assert_eq!(begin.room_id, radionoise_wire::messages::RoomId([2; 16]));
        assert_eq!(begin.last_seen_epoch, 1);
        assert_eq!(begin.wal_summary, vec![range]);

        let verdict = ResumeVerdict {
            decision: ResumeDecision::Partial { from_seq: 4 },
        };
        core.handle(&mut host, corr, Message::ResumeVerdict(verdict))
            .unwrap();
        assert_eq!(core.resume_verdict(), Some(verdict));
        assert_eq!(core.state(), PeerState::Ready);
    }

    #[test]
    fn resume_uses_its_own_correlation_slot() {
        use radionoise_wire::messages::{ResumeDecision, ResumeRange, ResumeVerdict};

        let region = RegionKey { x: 0, z: 0 };
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        core.handle(&mut host, 1, ack(true)).unwrap();
        core.handle(
            &mut host,
            2,
            empty_manifest(),
        )
        .unwrap();
        core.handle(&mut host, 0, grant()).unwrap();
        assert_eq!(core.state(), PeerState::Ready);
        host.take_sent();

        let range = ResumeRange {
            region,
            epoch: 1,
            from_seq: 1,
            to_seq: 1,
        };
        assert!(core.resume(&mut host, 1, vec![range.clone()]));
        let sent = host.take_sent();
        let resume_corr = sent[0].1;
        assert!(matches!(&sent[0].2, Message::ResumeBegin(_)));

        // 别的请求（例如拉 blob 的 ChunkIndexReq）占着共享槽，不影响 RESUME。
        core.pending_corr = Some(resume_corr + 100);
        // 还没等到裁决时再次 RESUME 被拒，不覆盖在途的。
        assert!(!core.resume(&mut host, 1, vec![range]));
        assert!(host.take_sent().is_empty());

        core.handle(
            &mut host,
            resume_corr,
            Message::ResumeVerdict(ResumeVerdict {
                decision: ResumeDecision::Accept,
            }),
        )
        .unwrap();
        assert_eq!(core.acked_seq(region, 1), 1);
        assert_eq!(core.pending_corr, Some(resume_corr + 100));
    }

    #[test]
    fn resume_verdict_advances_the_confirmed_sequence() {
        use radionoise_wire::messages::{ManifestResp, ResumeDecision, ResumeRange, ResumeVerdict};

        let region = RegionKey { x: 0, z: 0 };
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        core.handle(&mut host, 1, ack(true)).unwrap();
        core.handle(
            &mut host,
            2,
            empty_manifest(),
        )
        .unwrap();
        core.handle(&mut host, 0, grant()).unwrap();
        assert_eq!(core.state(), PeerState::Ready);
        host.take_sent();
        assert_eq!(core.acked_seq(region, 1), 0);

        let range = |from_seq, to_seq| ResumeRange {
            region,
            epoch: 1,
            from_seq,
            to_seq,
        };
        let resume = |core: &mut PeerCore, host: &mut MockHost, range: ResumeRange| -> u32 {
            assert!(core.resume(host, 1, vec![range]));
            let sent = host.take_sent();
            assert_eq!(sent.len(), 1);
            match &sent[0].2 {
                Message::ResumeBegin(_) => sent[0].1,
                other => panic!("expected ResumeBegin, got {other:?}"),
            }
        };

        // Accept 1..3：确认到 3。
        let corr = resume(&mut core, &mut host, range(1, 3));
        core.handle(
            &mut host,
            corr,
            Message::ResumeVerdict(ResumeVerdict {
                decision: ResumeDecision::Accept,
            }),
        )
        .unwrap();
        assert_eq!(core.acked_seq(region, 1), 3);

        // 单段 Partial{5}：确认到 4。
        let corr = resume(&mut core, &mut host, range(6, 8));
        core.handle(
            &mut host,
            corr,
            Message::ResumeVerdict(ResumeVerdict {
                decision: ResumeDecision::Partial { from_seq: 5 },
            }),
        )
        .unwrap();
        assert_eq!(core.acked_seq(region, 1), 4);

        // Reject 清掉确认。
        let corr = resume(&mut core, &mut host, range(6, 8));
        core.handle(
            &mut host,
            corr,
            Message::ResumeVerdict(ResumeVerdict {
                decision: ResumeDecision::Reject {
                    rollback_to_tick: 0,
                },
            }),
        )
        .unwrap();
        assert_eq!(core.acked_seq(region, 1), 0);
    }

    #[test]
    fn state_delta_waits_for_the_checkpoint_tree_and_chains() {
        use radionoise_wire::checkpoint::{Checkpoint, Tree, TreeEntry};
        use radionoise_wire::messages::{PlayerId, Signature};

        let region = RegionKey { x: 0, z: 0 };
        let chunk = ChunkPos { x: 0, z: 0 };
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        core.handle(&mut host, 1, ack(true)).unwrap();
        core.handle(
            &mut host,
            2,
            empty_manifest(),
        )
        .unwrap();
        core.handle(&mut host, 0, grant()).unwrap();
        assert_eq!(core.state(), PeerState::Ready);

        // 新 epoch 2 的检查点在 tick 50，但 tree 还没到。
        let tree = Tree {
            region,
            chunks: vec![TreeEntry {
                chunk,
                blob: BlobId([2; 32]),
                state: [2; 32],
            }],
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        let checkpoint = Checkpoint {
            region,
            epoch: 2,
            tick: 50,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [5; 32],
            created_ms: 0,
            author: PlayerId([1; 16]),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        let checkpoint_bytes = checkpoint.to_bytes().unwrap();
        core.checkpoints
            .ingest_blob(checkpoint.id().unwrap(), &checkpoint_bytes, None);
        assert!(core.checkpoints.waiting_tree(region, 2, 50));

        // tree 未到，从 tick 50 起的两条增量先挂起；第二条接在第一条后面。
        let first = StateDelta {
            region,
            epoch: 2,
            from_tick: 50,
            to_tick: 51,
            changes: vec![TreeEntry {
                chunk,
                blob: BlobId([3; 32]),
                state: [3; 32],
            }],
        };
        let second = StateDelta {
            region,
            epoch: 2,
            from_tick: 51,
            to_tick: 52,
            changes: vec![TreeEntry {
                chunk,
                blob: BlobId([4; 32]),
                state: [4; 32],
            }],
        };
        core.handle(&mut host, 0, Message::StateDelta(first))
            .unwrap();
        core.handle(&mut host, 0, Message::StateDelta(second))
            .unwrap();
        assert!(core.region_state(region).is_none());
        assert_eq!(core.pending_deltas.len(), 2);

        // tree 到了：按顺序接上两条增量。
        core.checkpoints.ingest_blob(tree_id, &tree_bytes, None);
        core.retry_pending_deltas(&mut host);
        assert!(core.pending_deltas.is_empty());
        let state = core.region_state(region).unwrap();
        assert_eq!(state.epoch(), 2);
        assert_eq!(state.tick(), 52);
        assert_eq!(state.chunk(chunk).unwrap().blob, BlobId([4; 32]));
    }

    #[test]
    fn state_delta_after_a_new_epoch_rebuilds_the_peer_table() {
        use radionoise_wire::checkpoint::{Checkpoint, Tree, TreeEntry};
        use radionoise_wire::messages::{PlayerId, Signature};

        let region = RegionKey { x: 0, z: 0 };
        let chunk = ChunkPos { x: 0, z: 0 };
        let old_blob = BlobId([1; 32]);
        let new_blob = BlobId([2; 32]);
        let third_blob = BlobId([3; 32]);

        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        core.handle(&mut host, 1, ack(true)).unwrap();
        core.handle(
            &mut host,
            2,
            empty_manifest(),
        )
        .unwrap();
        core.handle(&mut host, 0, grant()).unwrap();
        assert_eq!(core.state(), PeerState::Ready);

        // 旧 epoch 1 的表停在 tick 40。
        core.regions.insert(
            region,
            RegionState::from_entries(
                region,
                1,
                40,
                &[TreeEntry {
                    chunk,
                    blob: old_blob,
                    state: [1; 32],
                }],
            ),
        );
        // 新 epoch 2 的基线检查点在 tick 50。
        let tree = Tree {
            region,
            chunks: vec![TreeEntry {
                chunk,
                blob: new_blob,
                state: [2; 32],
            }],
        };
        let tree_bytes = tree.to_bytes().unwrap();
        let tree_id = tree.id().unwrap();
        core.checkpoints.ingest_blob(tree_id, &tree_bytes, None);
        let checkpoint = Checkpoint {
            region,
            epoch: 2,
            tick: 50,
            parents: Vec::new(),
            tree: tree_id,
            state_hash: [5; 32],
            created_ms: 0,
            author: PlayerId([1; 16]),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        let checkpoint_bytes = checkpoint.to_bytes().unwrap();
        core.checkpoints
            .ingest_blob(checkpoint.id().unwrap(), &checkpoint_bytes, None);

        // epoch 2 的第一条增量：用新 epoch 的检查点基线重建，再应用。
        let delta = StateDelta {
            region,
            epoch: 2,
            from_tick: 50,
            to_tick: 51,
            changes: vec![TreeEntry {
                chunk,
                blob: third_blob,
                state: [3; 32],
            }],
        };
        core.handle(&mut host, 0, Message::StateDelta(delta)).unwrap();
        let state = core.region_state(region).unwrap();
        assert_eq!(state.epoch(), 2);
        assert_eq!(state.tick(), 51);
        assert_eq!(state.chunk(chunk).unwrap().blob, third_blob);

        // 迟到的 epoch 1 增量不影响新表。
        let stale = StateDelta {
            region,
            epoch: 1,
            from_tick: 40,
            to_tick: 41,
            changes: vec![TreeEntry {
                chunk,
                blob: old_blob,
                state: [1; 32],
            }],
        };
        core.handle(&mut host, 0, Message::StateDelta(stale)).unwrap();
        let state = core.region_state(region).unwrap();
        assert_eq!(state.epoch(), 2);
        assert_eq!(state.tick(), 51);
    }

    #[test]
    fn empty_blob_replies_abandon_the_fetch_without_failing() {
        let blob = BlobId([0x44; 32]);
        let ready = |chunks: bool, host: &mut MockHost| {
            let mut config = config();
            if chunks {
                config.caps = config.caps.union(CapabilityBitmap::CHUNK);
            }
            let mut core = PeerCore::new(config, ContentCache::new());
            core.start(host);
            core.handle(host, 1, ack(true)).unwrap();
            core.handle(
                host,
                2,
                empty_manifest(),
            )
            .unwrap();
            core.handle(host, 0, grant()).unwrap();
            assert_eq!(core.state(), PeerState::Ready);
            if chunks {
                core.server_caps = core.server_caps.union(CapabilityBitmap::CHUNK);
            }
            host.take_sent();
            core
        };

        // 整块拉取：对端回空片，放弃这个 blob，状态保持 Ready。
        let mut host = MockHost::default();
        let mut core = ready(false, &mut host);
        assert_eq!(core.want(&mut host, &[blob]), 1);
        let sent = host.take_sent();
        let corr = sent[0].1;
        assert!(matches!(&sent[0].2, Message::BlobReq(req) if req.blob == blob));
        core.handle(
            &mut host,
            corr,
            Message::BlobChunk(BlobChunk {
                blob,
                offset: 0,
                data: Vec::new(),
                last: true,
            }),
        )
        .unwrap();
        assert_eq!(core.state(), PeerState::Ready);
        assert!(core.current.is_none());
        assert!(!core.expected.contains_key(&blob));

        // 分块拉取：对端回空清单，同样放弃而不是把空数据当坏内容。
        let mut host = MockHost::default();
        let mut core = ready(true, &mut host);
        assert_eq!(core.want(&mut host, &[blob]), 1);
        let sent = host.take_sent();
        let corr = sent[0].1;
        assert!(matches!(&sent[0].2, Message::ChunkIndexReq(req) if req.blob == blob));
        core.handle(
            &mut host,
            corr,
            Message::ChunkIndex(ChunkIndex {
                blob,
                total_len: 0,
                chunks: Vec::new(),
            }),
        )
        .unwrap();
        assert_eq!(core.state(), PeerState::Ready);
        assert!(core.current.is_none());
        assert!(!core.expected.contains_key(&blob));
    }

    #[test]
    fn patch_decline_falls_back_to_whole_blob() {
        use radionoise_wire::checkpoint::TreeEntry;
        use radionoise_wire::messages::PatchResp;

        let region = RegionKey { x: 0, z: 0 };
        let base_data: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        let mut target_data = base_data.clone();
        target_data.splice(5_000..5_000, vec![1, 2, 3, 4]);
        let base_blob = BlobId(sha256(&base_data));
        let target_blob = BlobId(sha256(&target_data));
        let chunk = ChunkPos { x: 0, z: 0 };

        let mut host = MockHost::default();
        host.seed_cache(base_blob, base_data.clone());
        let mut config = config();
        config.caps = config.caps.union(CapabilityBitmap::PATCH);
        let mut core = PeerCore::new(config, ContentCache::new());
        core.server_caps = CapabilityBitmap::PATCH;
        core.preload(&mut host);
        core.state = PeerState::Ready;
        core.regions.insert(
            region,
            RegionState::from_entries(
                region,
                1,
                40,
                &[TreeEntry {
                    chunk,
                    blob: base_blob,
                    state: [1; 32],
                }],
            ),
        );
        host.take_sent();

        let delta = StateDelta {
            region,
            epoch: 1,
            from_tick: 40,
            to_tick: 41,
            changes: vec![TreeEntry {
                chunk,
                blob: target_blob,
                state: [2; 32],
            }],
        };
        core.handle(&mut host, 0, Message::StateDelta(delta)).unwrap();
        let sent = host.take_sent();
        assert_eq!(sent.len(), 1);
        let Message::PatchReq(request) = &sent[0].2 else {
            panic!("expected PatchReq, got {:?}", sent[0].2);
        };
        assert_eq!(request.base, base_blob);
        assert_eq!(request.blob, target_blob);

        core.handle(
            &mut host,
            0,
            Message::PatchResp(PatchResp {
                base: base_blob,
                blob: target_blob,
                patch: None,
            }),
        )
        .unwrap();
        let sent = host.take_sent();
        let (corr, request) = sent
            .iter()
            .find_map(|(_, corr, message)| match message {
                Message::BlobReq(req) => Some((*corr, req.clone())),
                _ => None,
            })
            .unwrap();
        assert_eq!(request.blob, target_blob);
        assert_eq!(request.offset, 0);

        core.handle(
            &mut host,
            corr,
            Message::BlobChunk(BlobChunk {
                blob: target_blob,
                offset: 0,
                data: target_data.clone(),
                last: true,
            }),
        )
        .unwrap();
        assert!(core.cache().contains(&target_blob));
    }

    #[test]
    fn manifest_removal_prunes_unreferenced_chunks() {
        use radionoise_wire::chunking::{Chunking, split};
        use radionoise_wire::messages::ManifestResp;

        let synth = |seed: u64| -> Vec<u8> {
            (0..100_000u32)
                .map(|i| {
                    let mut z = (u64::from(i) + seed).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                    (z ^ (z >> 27)) as u8
                })
                .collect()
        };
        let kept_data = synth(1);
        let removed_data = synth(2);
        let kept = BlobId(sha256(&kept_data));
        let removed = BlobId(sha256(&removed_data));
        let mut host = MockHost::default();
        host.seed_cache(kept, kept_data.clone());
        host.seed_cache(removed, removed_data.clone());
        for part in split(&kept_data, Chunking::DEFAULT) {
            host.seed_chunk(BlobId(sha256(part)), part.to_vec());
        }
        for part in split(&removed_data, Chunking::DEFAULT) {
            host.seed_chunk(BlobId(sha256(part)), part.to_vec());
        }
        let mut core = PeerCore::new(config(), ContentCache::new());
        core.preload(&mut host);
        assert!(core.cache().contains(&kept));
        assert!(core.cache().contains(&removed));

        core.state = PeerState::AwaitManifest;
        core.authority_pubkey = Some(authority_keys().public_key());
        core.pending_corr = Some(2);
        core.handle(
            &mut host,
            2,
            sign_manifest(
                ManifestResp {
                    logic: Vec::new(),
                    assets: Vec::new(),
                    data: Vec::new(),
                    removed: vec![removed],
                    sig: Signature([0; 64]),
                },
                &authority_keys(),
            ),
        )
        .unwrap();

        assert!(!core.cache().contains(&removed));
        assert!(core.cache().contains(&kept));
        for part in split(&removed_data, Chunking::DEFAULT) {
            assert!(host.chunk(&BlobId(sha256(part))).is_none());
        }
        for part in split(&kept_data, Chunking::DEFAULT) {
            assert!(host.chunk(&BlobId(sha256(part))).is_some());
        }
    }

    #[test]
    fn tick_actions_wait_for_ack_and_can_be_resent() {
        use radionoise_wire::messages::{Lease, ManifestResp, PlayerId, TickAck};

        let region = RegionKey { x: 0, z: 0 };
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        assert_eq!(core.request_tick_action(&mut host, region, 1, vec![1]), None);
        core.start(&mut host);
        core.handle(&mut host, 1, ack(true)).unwrap();
        core.handle(
            &mut host,
            2,
            empty_manifest(),
        )
        .unwrap();
        core.handle(
            &mut host,
            0,
            Message::Grant(Grant {
                leases: vec![Lease {
                    region,
                    owner_uuid: PlayerId([1; 16]),
                    epoch: 1,
                    expires_at: 1000,
                    tick_budget_ms: 50,
                    subscribers: Vec::new(),
                }],
                subscribe_only: Vec::new(),
                tick_budget_ms: 50,
            }),
        )
        .unwrap();
        assert_eq!(core.state(), PeerState::Ready);
        host.take_sent();

        assert_eq!(
            core.request_tick_action(&mut host, region, 10, vec![7]),
            Some(1)
        );
        let sent = host.take_sent();
        assert_eq!(sent.len(), 1);
        let Message::TickRequest(request) = &sent[0].2 else {
            panic!("expected TickRequest, got {:?}", sent[0].2);
        };
        assert_eq!(request.region, region);
        assert_eq!(request.epoch, 1);
        assert_eq!(request.seq, 1);
        assert_eq!(request.tick, 10);
        assert_eq!(request.action, vec![7]);

        assert_eq!(
            core.request_tick_action(&mut host, region, 11, vec![8]),
            Some(2)
        );
        // 没有租约的区域不发。
        assert_eq!(
            core.request_tick_action(&mut host, RegionKey { x: 5, z: 5 }, 11, vec![9]),
            None
        );
        host.take_sent();

        // 被拒绝的保留在待确认队列里；接受的那条才移除。
        core.handle(
            &mut host,
            0,
            Message::TickAck(TickAck {
                region,
                epoch: 1,
                seq: 2,
                accepted: false,
            }),
        )
        .unwrap();
        assert_eq!(core.pending_tick_actions().len(), 2);
        core.handle(
            &mut host,
            0,
            Message::TickAck(TickAck {
                region,
                epoch: 1,
                seq: 1,
                accepted: true,
            }),
        )
        .unwrap();
        assert_eq!(core.pending_tick_actions().len(), 1);
        assert_eq!(core.pending_tick_actions()[0].seq, 2);

        // 重发沿用原序号。
        assert_eq!(core.resend_tick_actions(&mut host), 1);
        let sent = host.take_sent();
        assert!(matches!(
            &sent[0].2,
            Message::TickRequest(request) if request.seq == 2 && request.epoch == 1
        ));
        core.handle(
            &mut host,
            0,
            Message::TickAck(TickAck {
                region,
                epoch: 1,
                seq: 2,
                accepted: true,
            }),
        )
        .unwrap();
        assert!(core.pending_tick_actions().is_empty());

        // 撤回清掉该区域旧 epoch 的待确认操作，之后没有租约就不再发。
        assert_eq!(
            core.request_tick_action(&mut host, region, 12, vec![9]),
            Some(3)
        );
        core.handle(&mut host, 0, Message::Revoke(Revoke { region, epoch: 2 }))
            .unwrap();
        assert!(core.pending_tick_actions().is_empty());
        assert_eq!(
            core.request_tick_action(&mut host, region, 13, vec![9]),
            None
        );
    }

    #[test]
    fn expired_leases_stop_tick_actions_until_a_new_grant() {
        use radionoise_wire::messages::{Lease, PlayerId};

        let region = RegionKey { x: 0, z: 0 };
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        core.handle(&mut host, 1, ack(true)).unwrap();
        core.handle(
            &mut host,
            2,
            empty_manifest(),
        )
        .unwrap();
        let grant = |epoch: u64, expires_at: i64| {
            Message::Grant(Grant {
                leases: vec![Lease {
                    region,
                    owner_uuid: PlayerId([1; 16]),
                    epoch,
                    expires_at,
                    tick_budget_ms: 50,
                    subscribers: Vec::new(),
                }],
                subscribe_only: Vec::new(),
                tick_budget_ms: 50,
            })
        };
        core.handle(&mut host, 0, grant(1, 1000)).unwrap();
        assert_eq!(core.state(), PeerState::Ready);
        host.take_sent();

        // 租约有效时能发。
        assert_eq!(
            core.request_tick_action(&mut host, region, 10, vec![1]),
            Some(1)
        );
        host.take_sent();

        // 租约到期后不发新操作，也不重发旧操作；旧操作从待确认队列清掉。
        host.set_clock(1000);
        assert_eq!(
            core.request_tick_action(&mut host, region, 11, vec![2]),
            None
        );
        assert!(host.take_sent().is_empty());
        assert_eq!(core.resend_tick_actions(&mut host), 0);
        assert!(core.pending_tick_actions().is_empty());

        // 同 epoch 的新 GRANT 只延长到期时间，序号接着旧值。
        host.set_clock(1100);
        core.handle(&mut host, 0, grant(1, 5000)).unwrap();
        assert_eq!(
            core.request_tick_action(&mut host, region, 12, vec![3]),
            Some(2)
        );
        host.take_sent();

        // 新 epoch 的 GRANT：旧 epoch 的待确认操作清掉，序号从 1 重新开始。
        host.set_clock(1200);
        core.handle(&mut host, 0, grant(2, 5000)).unwrap();
        assert!(core.pending_tick_actions().is_empty());
        assert_eq!(
            core.request_tick_action(&mut host, region, 13, vec![4]),
            Some(1)
        );
    }

    fn ready_for_handover() -> (PeerCore, MockHost) {
        use radionoise_wire::messages::ManifestResp;

        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        core.handle(&mut host, 1, ack(true)).unwrap();
        core.handle(
            &mut host,
            2,
            empty_manifest(),
        )
        .unwrap();
        core.handle(&mut host, 0, grant()).unwrap();
        assert_eq!(core.state(), PeerState::Ready);
        host.take_sent();
        (core, host)
    }

    #[test]
    fn longterm_identity_is_sent_after_hello_ack_and_signs_checkpoints() {
        let seed = [0x3c; 32];
        let identity = SessionKeys::from_seed(seed);
        let mut core = PeerCore::new(config_with_longterm(seed), ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        let session = core.session_pubkey().expect("session pubkey");
        core.handle(&mut host, 1, ack(true)).unwrap();
        let sent = host.take_sent();
        let identity_message = sent
            .iter()
            .find_map(|(_, _, message)| match message {
                Message::LongTermIdentity(identity) => Some(identity.clone()),
                _ => None,
            })
            .expect("long-term identity after hello ack");
        assert_eq!(identity_message.pubkey, identity.public_key());
        assert!(crate::ticket::verify_identity_bind(
            &identity_message.pubkey,
            &session,
            &identity_message.proof
        ));
        assert_eq!(core.longterm_pubkey(), Some(identity.public_key()));

        let checkpoint = Checkpoint {
            region: RegionKey { x: 0, z: 0 },
            epoch: 1,
            tick: 10,
            parents: Vec::new(),
            tree: BlobId([3; 32]),
            state_hash: [4; 32],
            created_ms: 5,
            author: PlayerId([1; 16]),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        let sig = core.sign_checkpoint(&checkpoint);
        assert_ne!(sig, Signature([0; 64]));
        let mut signed = checkpoint;
        signed.sig = sig;
        assert!(crate::ticket::verify_checkpoint(
            &identity.public_key(),
            &signed
        ));
    }

    #[test]
    fn local_authority_checkpoints_are_signed_with_the_longterm_key() {
        let seed = [0x5c; 32];
        let identity = SessionKeys::from_seed(seed);
        let (mut core, mut host) = ready_with_longterm(seed);
        let mut local = crate::local::LocalAuthority::new();
        let region = RegionKey { x: 0, z: 0 };
        assert!(local.attach(&mut host, region, 1, 5, &[]));
        local.advance(6);
        assert!(local.checkpoint_now(&mut host, &mut core, region));
        let checkpoint = host
            .take_sent()
            .into_iter()
            .find_map(|(_, _, message)| match message {
                Message::CheckpointTips(tips) => tips.tips.into_iter().next(),
                _ => None,
            })
            .expect("checkpoint tip");
        assert_ne!(checkpoint.sig, Signature([0; 64]));
        assert!(crate::ticket::verify_checkpoint(
            &identity.public_key(),
            &checkpoint
        ));
    }

    #[test]
    fn a_new_session_with_the_same_identity_extends_the_checkpoint_chain() {
        let seed = [0x6d; 32];
        let identity = SessionKeys::from_seed(seed);
        let region = RegionKey { x: 0, z: 0 };
        let first = {
            let (mut core, mut host) = ready_with_longterm(seed);
            let mut local = crate::local::LocalAuthority::new();
            assert!(local.attach(&mut host, region, 1, 5, &[]));
            local.advance(6);
            assert!(local.checkpoint_now(&mut host, &mut core, region));
            host.take_sent()
                .into_iter()
                .find_map(|(_, _, message)| match message {
                    Message::CheckpointTips(tips) => tips.tips.into_iter().next(),
                    _ => None,
                })
                .expect("first checkpoint tip")
        };
        assert!(crate::ticket::verify_checkpoint(
            &identity.public_key(),
            &first
        ));

        // 模拟重启：新的会话用同一个长期身份种子，先回到旧 tip 再落下一个检查点。
        let (mut core, mut host) = ready_with_longterm(seed);
        core.handle(
            &mut host,
            0,
            Message::CheckpointTips(CheckpointTips {
                region,
                tips: vec![first.clone()],
            }),
        )
        .unwrap();
        let mut local = crate::local::LocalAuthority::new();
        assert!(local.attach(&mut host, region, 1, first.tick, &[]));
        local.advance(first.tick + 1);
        assert!(local.checkpoint_now(&mut host, &mut core, region));
        let second = host
            .take_sent()
            .into_iter()
            .find_map(|(_, _, message)| match message {
                Message::CheckpointTips(tips) => tips.tips.into_iter().next(),
                _ => None,
            })
            .expect("second checkpoint tip");
        assert_eq!(second.parents, vec![first.id().unwrap()]);
        assert!(crate::ticket::verify_checkpoint(
            &identity.public_key(),
            &second
        ));
        assert!(crate::ticket::verify_checkpoint(
            &identity.public_key(),
            &first
        ));
    }

    #[test]
    fn pinned_content_covers_manifest_and_inflight_blobs() {
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        core.handle(&mut host, 1, ack(true)).unwrap();
        let manifest = sign_manifest(
            ManifestResp {
                logic: vec![LogicEntry {
                    logic_id: "radionoise:core".into(),
                    blob: BlobId([1; 32]),
                    abi: 1,
                    hash: sha256(b"one"),
                    sig: Signature([0; 64]),
                }],
                assets: vec![BlobEntry {
                    blob: BlobId([2; 32]),
                    size: 3,
                    hash: sha256(b"two"),
                    sig: Signature([0; 64]),
                }],
                data: vec![BlobEntry {
                    blob: BlobId([3; 32]),
                    size: 4,
                    hash: sha256(b"data"),
                    sig: Signature([0; 64]),
                }],
                removed: Vec::new(),
                sig: Signature([0; 64]),
            },
            &authority_keys(),
        );
        core.handle(&mut host, 2, manifest).unwrap();
        let pinned = core.pinned_content();
        for id in [1u8, 2, 3] {
            assert!(pinned.contains(&BlobId([id; 32])), "missing {id}");
        }
    }

    #[test]
    fn forgetting_a_cached_blob_makes_it_wantable_again() {
        let (mut core, mut host) = ready_for_handover();
        let data = b"cached-again".to_vec();
        let id = BlobId(sha256(&data));
        host.seed_cache(id, data);
        core.preload(&mut host);
        assert_eq!(core.want(&mut host, &[id]), 0);
        core.forget_cached(&[id]);
        assert_eq!(core.want(&mut host, &[id]), 1);
    }

    #[test]
    fn peer_endpoints_are_announced_and_the_peer_list_is_kept() {
        let (mut core, mut host) = ready_for_handover();
        let endpoints = vec![
            "127.0.0.1:25570".to_string(),
            "10.0.0.2:25570".to_string(),
        ];
        assert!(core.set_peer_endpoints(&mut host, &endpoints));
        assert_eq!(core.local_endpoints(), endpoints.as_slice());
        match host.take_sent().as_slice() {
            [(Channel::Control, 0, Message::PeerEndpoint(announce))] => {
                assert_eq!(announce.endpoints, endpoints);
            }
            other => panic!("expected PEER_ENDPOINT, got {other:?}"),
        }

        // 目录每 200 tick 重发一次；中间 tick 不发。期间会有别的控制帧（如票据请求），只看 PEER_ENDPOINT。
        for _ in 0..KEEPALIVE_INTERVAL_TICKS - 1 {
            core.on_tick(&mut host);
        }
        let early = host.take_sent();
        assert!(
            !early
                .iter()
                .any(|(_, _, message)| matches!(message, Message::PeerEndpoint(_))),
            "unexpected early PEER_ENDPOINT: {early:?}"
        );
        core.on_tick(&mut host);
        let refreshed: Vec<_> = host
            .take_sent()
            .into_iter()
            .filter(|(_, _, message)| matches!(message, Message::PeerEndpoint(_)))
            .collect();
        match refreshed.as_slice() {
            [(Channel::Control, 0, Message::PeerEndpoint(announce))] => {
                assert_eq!(announce.endpoints, endpoints);
            }
            other => panic!("expected a refreshed PEER_ENDPOINT, got {other:?}"),
        }

        let other = PeerEntry {
            player: PlayerId([2; 16]),
            endpoints: vec!["10.0.0.3:25570".to_string()],
            regions: vec![RegionKey { x: 1, z: 0 }],
            caps: CapabilityBitmap::HOST,
            session_pubkey: [7; 32],
            long_term_pubkey: None,
        };
        let own = PeerEntry {
            player: PlayerId([1; 16]),
            endpoints: vec!["10.0.0.2:25570".to_string()],
            regions: vec![],
            caps: CapabilityBitmap::HOST,
            session_pubkey: [8; 32],
            long_term_pubkey: None,
        };
        core.handle(
            &mut host,
            0,
            Message::PeerList(PeerList {
                peers: vec![other.clone(), own],
            }),
        )
        .unwrap();
        assert_eq!(core.peers(), &[other]);
    }

    #[test]
    fn endpoints_set_before_ready_are_announced_after_the_grant() {
        let mut core = PeerCore::new(config(), ContentCache::new());
        let mut host = MockHost::default();
        core.start(&mut host);
        core.handle(&mut host, 1, ack(true)).unwrap();
        host.take_sent();
        assert!(!core.set_peer_endpoints(
            &mut host,
            &["127.0.0.1:25570".to_string()]
        ));
        assert!(host.take_sent().is_empty());

        core.handle(
            &mut host,
            2,
            empty_manifest(),
        )
        .unwrap();
        core.handle(&mut host, 0, grant()).unwrap();
        assert_eq!(core.state(), PeerState::Ready);
        host.take_sent();
        core.on_tick(&mut host);
        match host.take_sent().as_slice() {
            [(Channel::Control, 0, Message::PeerEndpoint(announce))] => {
                assert_eq!(announce.endpoints, vec!["127.0.0.1:25570".to_string()]);
            }
            other => panic!("expected PEER_ENDPOINT, got {other:?}"),
        }
    }

    #[test]
    fn a_peer_identity_carries_seed_ticket_and_authority_key() {
        let (core, _host) = ready_for_handover();
        let identity = core.c1_identity().expect("c1 identity");
        let mut seed = [0u8; 32];
        for (index, byte) in seed.iter_mut().enumerate() {
            *byte = index as u8;
        }
        assert_eq!(identity.seed, seed);
        assert_eq!(identity.authority_pubkey, authority_keys().public_key());
        assert_eq!(identity.ticket.session_pubkey, session_pubkey());
        assert!(verify_ticket(&identity.authority_pubkey, &identity.ticket));
    }

    #[test]
    fn handover_messages_flow_between_two_peers_on_the_peer_channel() {
        let (mut sender, mut sender_host) = ready_for_handover();
        let (mut receiver, mut receiver_host) = ready_for_handover();
        let entity = EntityId([0x51; 16]);
        assert!(sender.begin_handover(&mut sender_host, entity, vec![1, 2, 3], 4, 5));
        assert!(sender.handover_frozen(entity));

        let sent = sender_host.take_sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, Channel::Peer);
        let Message::HandoverPrepare(prepare) = sent[0].2.clone() else {
            panic!("expected HANDOVER_PREPARE");
        };
        receiver
            .handle_peer(&mut receiver_host, 0, Message::HandoverPrepare(prepare))
            .unwrap();
        receiver.on_tick(&mut receiver_host);
        receiver.on_tick(&mut receiver_host);
        let sent = receiver_host.take_sent();
        let ready = sent
            .iter()
            .find_map(|(channel, _, message)| match (channel, message) {
                (Channel::Peer, Message::HandoverReady(ready)) => Some(ready.clone()),
                _ => None,
            })
            .expect("HANDOVER_READY");

        sender
            .handle_peer(&mut sender_host, 0, Message::HandoverReady(ready))
            .unwrap();
        assert!(!sender.handover_frozen(entity));
        let sent = sender_host.take_sent();
        let commit = sent
            .iter()
            .find_map(|(channel, _, message)| match (channel, message) {
                (Channel::Peer, Message::HandoverCommit(commit)) => Some(commit.clone()),
                _ => None,
            })
            .expect("HANDOVER_COMMIT");
        assert_eq!(commit.last_tick, 0);

        receiver
            .handle_peer(&mut receiver_host, 0, Message::HandoverCommit(commit))
            .unwrap();
        let adopted = receiver.pop_adopted().expect("adopted");
        assert_eq!(adopted.entity, entity);
        assert_eq!(adopted.state, vec![1, 2, 3]);
        assert_eq!(adopted.last_tick, 0);
        assert_eq!(adopted.catch_up, 2);
        assert!(receiver.pop_adopted().is_none());

        // 控制通道的消息不走对等入口。
        assert!(matches!(
            receiver.handle_peer(&mut receiver_host, 0, grant()),
            Err(CoreError::WrongState { .. })
        ));
    }
}
