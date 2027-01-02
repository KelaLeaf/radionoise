//! P1 用到的消息类型。字段照 `radionoise-wire-protocol.md` 抄。

use serde::de::Visitor;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::checkpoint::{Checkpoint, TreeEntry};
use crate::frame::{Frame, FrameError};
use crate::patch::Patch;
use crate::FRAME_VERSION;

/// C0 是控制通道（握手、租约、证据），C1 是对等通道（玩家之间直连）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    Control,
    Peer,
}

impl Channel {
    pub const fn code(self) -> u8 {
        match self {
            Self::Control => 0,
            Self::Peer => 1,
        }
    }

    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Control),
            1 => Some(Self::Peer),
            _ => None,
        }
    }
}

/// 消息类型，对应帧头里的 `type`。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum MessageType {
    Hello = 1,
    HelloAck = 2,
    ManifestReq = 3,
    ManifestResp = 4,
    BlobReq = 5,
    BlobChunk = 6,
    Grant = 7,
    TickDigest = 8,
    Revoke = 9,
    AssetReport = 10,
    CheckpointTips = 11,
    StateDelta = 12,
    HandoverPrepare = 13,
    HandoverReady = 14,
    HandoverCommit = 15,
    ChunkIndexReq = 16,
    ChunkIndex = 17,
    ChunkReq = 18,
    ChunkData = 19,
    ResumeBegin = 20,
    ResumeVerdict = 21,
    PatchReq = 22,
    PatchResp = 23,
    TickRequest = 24,
    TickAck = 25,
    LeaseKeepalive = 26,
    DivergenceReport = 27,
    CheckpointList = 28,
    RollbackTo = 29,
    PeerHello = 30,
    PeerAccept = 31,
    PeerConfirm = 32,
    TicketRequest = 33,
    TicketRenew = 34,
    PeerEndpoint = 35,
    PeerList = 36,
    LongTermIdentity = 37,
    IdentityList = 38,
    ManifestPrefetchReq = 39,
}

impl MessageType {
    pub const fn code(self) -> u16 {
        self as u16
    }

    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            1 => Some(Self::Hello),
            2 => Some(Self::HelloAck),
            3 => Some(Self::ManifestReq),
            4 => Some(Self::ManifestResp),
            5 => Some(Self::BlobReq),
            6 => Some(Self::BlobChunk),
            7 => Some(Self::Grant),
            8 => Some(Self::TickDigest),
            9 => Some(Self::Revoke),
            10 => Some(Self::AssetReport),
            11 => Some(Self::CheckpointTips),
            12 => Some(Self::StateDelta),
            13 => Some(Self::HandoverPrepare),
            14 => Some(Self::HandoverReady),
            15 => Some(Self::HandoverCommit),
            16 => Some(Self::ChunkIndexReq),
            17 => Some(Self::ChunkIndex),
            18 => Some(Self::ChunkReq),
            19 => Some(Self::ChunkData),
            20 => Some(Self::ResumeBegin),
            21 => Some(Self::ResumeVerdict),
            22 => Some(Self::PatchReq),
            23 => Some(Self::PatchResp),
            24 => Some(Self::TickRequest),
            25 => Some(Self::TickAck),
            26 => Some(Self::LeaseKeepalive),
            27 => Some(Self::DivergenceReport),
            28 => Some(Self::CheckpointList),
            29 => Some(Self::RollbackTo),
            30 => Some(Self::PeerHello),
            31 => Some(Self::PeerAccept),
            32 => Some(Self::PeerConfirm),
            33 => Some(Self::TicketRequest),
            34 => Some(Self::TicketRenew),
            35 => Some(Self::PeerEndpoint),
            36 => Some(Self::PeerList),
            37 => Some(Self::LongTermIdentity),
            38 => Some(Self::IdentityList),
            39 => Some(Self::ManifestPrefetchReq),
            _ => None,
        }
    }

    pub const fn channel(self) -> Channel {
        match self {
            Self::Hello | Self::HelloAck | Self::ManifestReq | Self::ManifestResp
            | Self::BlobReq | Self::BlobChunk | Self::Grant | Self::TickDigest | Self::Revoke
            | Self::AssetReport | Self::CheckpointTips | Self::StateDelta => Channel::Control,
            Self::HandoverPrepare | Self::HandoverReady | Self::HandoverCommit => Channel::Peer,
            Self::ChunkIndexReq | Self::ChunkIndex | Self::ChunkReq | Self::ChunkData => {
                Channel::Control
            }
            Self::ResumeBegin | Self::ResumeVerdict => Channel::Control,
            Self::PatchReq | Self::PatchResp => Channel::Control,
            Self::TickRequest | Self::TickAck => Channel::Control,
            Self::LeaseKeepalive => Channel::Control,
            Self::DivergenceReport | Self::CheckpointList | Self::RollbackTo => Channel::Control,
            Self::PeerHello | Self::PeerAccept | Self::PeerConfirm => Channel::Peer,
            Self::TicketRequest | Self::TicketRenew => Channel::Control,
            Self::PeerEndpoint
            | Self::PeerList
            | Self::LongTermIdentity
            | Self::IdentityList
            | Self::ManifestPrefetchReq => Channel::Control,
        }
    }
}

/// 内容地址。SHA-256。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BlobId(pub [u8; 32]);

/// 下游 UUID 的 16 字节。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PlayerId(pub [u8; 16]);

/// 实体的 16 字节标识。跨主机交接时沿用，不随区域改变。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EntityId(pub [u8; 16]);

/// 房间标识。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RoomId(pub [u8; 16]);

/// 区域坐标：8×8 区块打包后的格子坐标。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RegionKey {
    pub x: i32,
    pub z: i32,
}

/// 64 字节签名。serde 只给 ≤32 的数组自动实现，这里按字节序列化。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Signature(pub [u8; 64]);

impl Serialize for Signature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Signature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SignatureVisitor;
        impl Visitor<'_> for SignatureVisitor {
            type Value = Signature;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("64 字节签名")
            }
            fn visit_bytes<E>(self, v: &[u8]) -> Result<Signature, E>
            where
                E: serde::de::Error,
            {
                v.try_into()
                    .map(Signature)
                    .map_err(|_| E::invalid_length(v.len(), &self))
            }
        }
        deserializer.deserialize_bytes(SignatureVisitor)
    }
}

/// fencing token，随区域单调递增。
pub type Epoch = u64;

/// 能力位图：可托管 / 可做种 / 可中继 / 一个自定义载荷可装多帧 / 持久压缩流。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CapabilityBitmap(pub u32);

impl CapabilityBitmap {
    pub const NONE: Self = Self(0);
    pub const HOST: Self = Self(1 << 0);
    pub const SEED: Self = Self(1 << 1);
    pub const RELAY: Self = Self(1 << 2);
    pub const BATCH: Self = Self(1 << 3);
    pub const COMPRESS: Self = Self(1 << 4);
    pub const CHUNK: Self = Self(1 << 5);
    pub const PATCH: Self = Self(1 << 6);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Platform {
    pub os: String,
    pub arch: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NatType {
    Unknown,
    Open,
    Restricted,
    Symmetric,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalMetrics {
    pub cpu_cores: u16,
    pub mem_mb: u32,
    pub uplink_kbps: u32,
    pub nat_type: NatType,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RejectReason {
    ProtocolMismatch,
    WorldFormatMismatch,
    /// 加入方交的票据签名或会话公钥与权威签发的不符。
    TicketInvalid,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub protocol_version: u16,
    pub host_api_version: u32,
    pub content_schema_version: u16,
    pub world_format_version: u64,
    pub platform: Platform,
    pub cache_digest: [u8; 32],
    pub caps: CapabilityBitmap,
    pub local_metrics: LocalMetrics,
    /// 加入方这次的会话公钥（ed25519）；以后的票据与对等握手签名都认它。
    pub session_pubkey: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTicket {
    pub uuid: PlayerId,
    pub room_id: RoomId,
    pub epoch: Epoch,
    pub session_pubkey: [u8; 32],
    pub expires_at: i64,
    pub caps: CapabilityBitmap,
    pub sig: Signature,
}

impl SessionTicket {
    /// 签名覆盖的字段：玩家、房间、epoch、会话公钥、到期时间与能力位；`sig` 本身不算。
    pub fn signing_bytes(&self) -> Vec<u8> {
        postcard::to_allocvec(&(
            self.uuid,
            self.room_id,
            self.epoch,
            self.session_pubkey,
            self.expires_at,
            self.caps,
        ))
        .expect("ticket fields encode")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloAck {
    pub accepted: bool,
    pub reject_reason: Option<RejectReason>,
    pub session_ticket: SessionTicket,
    pub pinned_score_rule: [u8; 32],
    pub server_caps: CapabilityBitmap,
    pub tick_rate: u8,
    /// 权威的票据签名公钥；同一房间的对等方用它校验彼此的票据。
    pub authority_pubkey: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestReq {
    pub cache_digest: [u8; 32],
    pub have: Vec<BlobId>,
}

/// Ready 后向权威重取一次当前清单，客户端按它把下一版资源包缺的内容预取进缓存。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestPrefetchReq {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogicEntry {
    pub logic_id: String,
    pub blob: BlobId,
    pub abi: u32,
    pub hash: [u8; 32],
    pub sig: Signature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobEntry {
    pub blob: BlobId,
    pub size: u32,
    pub hash: [u8; 32],
    pub sig: Signature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestResp {
    pub logic: Vec<LogicEntry>,
    pub assets: Vec<BlobEntry>,
    pub data: Vec<BlobEntry>,
    pub removed: Vec<BlobId>,
    /// 整份清单的签名，覆盖逻辑、资源、数据条目与 `removed` 列表；条目自己的 `sig` 也在里面。
    pub sig: Signature,
}

/// 整份清单签名覆盖的域前缀。
const MANIFEST_RESP_SIGN_DOMAIN: &[u8] = b"radionoise-manifest-response\0";

impl ManifestResp {
    /// 整份清单签名覆盖的字节：域前缀，再是逻辑、资源、数据条目与 `removed` 的 postcard 编码。
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::from(MANIFEST_RESP_SIGN_DOMAIN);
        out.extend_from_slice(
            &postcard::to_allocvec(&(&self.logic, &self.assets, &self.data, &self.removed))
                .expect("manifest response signing bytes encode"),
        );
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobReq {
    pub blob: BlobId,
    pub offset: u32,
    pub len: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobChunk {
    pub blob: BlobId,
    pub offset: u32,
    pub data: Vec<u8>,
    pub last: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub region: RegionKey,
    pub owner_uuid: PlayerId,
    pub epoch: Epoch,
    pub expires_at: i64,
    pub tick_budget_ms: u16,
    pub subscribers: Vec<PlayerId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub leases: Vec<Lease>,
    pub subscribe_only: Vec<RegionKey>,
    pub tick_budget_ms: u16,
}

/// TICK_DIGEST 里随摘要上报的计数。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestCounts {
    pub blocks_changed: u32,
    pub entities: u32,
    pub fluid_ticks: u32,
    pub block_ticks: u32,
}

/// 权威撤回一个区域的租约；`epoch` 是新的 fencing token，旧 epoch 的摘要与状态消息作废。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revoke {
    pub region: RegionKey,
    pub epoch: Epoch,
}

/// 客户端安装或放弃清单里的资源包后的回报。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetReport {
    /// 这笔回报对应的资源包索引（清单的 `assets`）。
    pub assets: Vec<BlobId>,
    /// 清单里的资源包是否已装上并选中。
    pub applied: bool,
    /// 未装上的原因；装上时为空。
    pub detail: String,
}

/// 交换一个区域的检查点 tip。记录内联，缺的父检查点再按内容地址取。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointTips {
    pub region: RegionKey,
    pub tips: Vec<Checkpoint>,
}

/// 区块粒度的状态增量：变化的区块都指向新的快照 blob，未变的区块不重发。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateDelta {
    pub region: RegionKey,
    pub epoch: Epoch,
    pub from_tick: u64,
    pub to_tick: u64,
    pub changes: Vec<TreeEntry>,
}

/// 边界实体交接的准备消息：发送方冻结实体，把当前状态与 epoch 交给接收方。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoverPrepare {
    pub entity: EntityId,
    pub state: Vec<u8>,
    pub from_epoch: Epoch,
    pub to_epoch: Epoch,
}

/// 接收方确认准备完成；发送方收到后才发提交。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoverReady {
    pub entity: EntityId,
    pub to_epoch: Epoch,
}

/// 提交交接：发送方交出最终状态与最后 tick，接收方接管并按上限补 tick。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoverCommit {
    pub entity: EntityId,
    pub final_state: Vec<u8>,
    pub last_tick: u64,
    pub to_epoch: Epoch,
}

/// 请求一个 blob 的分块清单。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkIndexReq {
    pub blob: BlobId,
}

/// 一个 blob 的分块清单：总长与按顺序排列的分块 SHA-256。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkIndex {
    pub blob: BlobId,
    pub total_len: u64,
    pub chunks: Vec<BlobId>,
}

/// 请求 blob 里缺的分块。分块 id 是分块内容的 SHA-256。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkReq {
    pub blob: BlobId,
    pub chunks: Vec<BlobId>,
}

/// 一个分块的数据；`data` 为空表示给不出这个分块。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkData {
    pub blob: BlobId,
    pub chunk: BlobId,
    pub data: Vec<u8>,
}

/// 一段本地 WAL 的序号区间与它的 epoch。`hash` 字段暂未发送。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeRange {
    pub region: RegionKey,
    pub epoch: Epoch,
    pub from_seq: u64,
    pub to_seq: u64,
}

/// 重连时加入方交出的 WAL 摘要。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeBegin {
    pub room_id: RoomId,
    pub last_seen_epoch: Epoch,
    pub wal_summary: Vec<ResumeRange>,
}

/// 权威对本地变更的裁决。`Partial.from_seq` 是权威开始重放的序号，
/// 客户端丢弃 `seq >= from_seq` 的本地变更；`Reject.rollback_to_tick` 是回滚点。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResumeDecision {
    Accept,
    Partial { from_seq: u64 },
    Reject { rollback_to_tick: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeVerdict {
    pub decision: ResumeDecision,
}

/// 请求把基线 blob 改成目标 blob 的补丁。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchReq {
    pub base: BlobId,
    pub blob: BlobId,
}

/// 补丁应答。`patch` 为空表示给不出补丁（缺基线或目标、或补丁不比整块小）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchResp {
    pub base: BlobId,
    pub blob: BlobId,
    pub patch: Option<Patch>,
}

/// 本地做不了的 tick 操作，交回权威裁决。`seq` 在同一 `(region, epoch)` 内从 1 连续递增，重发沿用原序号。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TickRequest {
    pub region: RegionKey,
    pub epoch: Epoch,
    pub seq: u64,
    pub tick: u64,
    pub action: Vec<u8>,
}

/// 权威对请求的应答。`accepted` 为 false 表示没有有效租约、epoch 对不上或序号超过了待接的那一个。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TickAck {
    pub region: RegionKey,
    pub epoch: Epoch,
    pub seq: u64,
    pub accepted: bool,
}

/// 持有租约的加入方定时发的心跳。权威核对有效租约、owner 与 epoch 后把到期时间往后延，
/// 用完整 `GRANT` 把新到期时间告诉加入方。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseKeepalive {
    pub region: RegionKey,
    pub epoch: Epoch,
}

/// 区块所有者的 tick 摘要（协议 §8）。`state_hash` 的算法见 `digest` 模块。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TickDigest {
    pub region: RegionKey,
    pub epoch: Epoch,
    pub tick: u64,
    pub state_hash: [u8; 32],
    pub counts: DigestCounts,
    pub sig: Signature,
}

impl TickDigest {
    /// 签名覆盖的字段：区域、epoch、tick、状态摘要与四个计数；`sig` 本身不算。
    pub fn signing_bytes(&self) -> Vec<u8> {
        postcard::to_allocvec(&(
            self.region,
            self.epoch,
            self.tick,
            self.state_hash,
            self.counts,
        ))
        .expect("digest fields encode")
    }
}

/// 权威发现同一 tick 的摘要不一致时发给客户端。`from_tick` 是发现不一致的摘要 tick。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DivergenceReport {
    pub region: RegionKey,
    pub epoch: Epoch,
    pub from_tick: u64,
    pub authority_hash: [u8; 32],
}

/// 本地检查点上的一项：tick 与当时的区域摘要。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointMark {
    pub tick: u64,
    pub hash: [u8; 32],
}

/// 客户端回给权威的本地检查点清单，按 tick 从大到小。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointList {
    pub region: RegionKey,
    pub epoch: Epoch,
    pub marks: Vec<CheckpointMark>,
}

/// 权威指定回滚到的检查点；`blob` 是那一 tick 的 tree blob。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackTo {
    pub region: RegionKey,
    pub epoch: Epoch,
    pub tick: u64,
    pub blob: BlobId,
}

/// C1 握手第一条：发起方的票据、32 字节随机数与对 `"radionoise-c1-hello\0" + nonce` 的签名。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerHello {
    pub ticket: SessionTicket,
    pub nonce: [u8; 32],
    pub sig: Signature,
}

/// C1 握手第二条：应答方的票据、自己的随机数与对
/// `"radionoise-c1-accept\0" + 发起方随机数 + 应答方随机数` 的签名。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAccept {
    pub ticket: SessionTicket,
    pub nonce: [u8; 32],
    pub sig: Signature,
}

/// C1 握手第三条：发起方对
/// `"radionoise-c1-confirm\0" + 发起方随机数 + 应答方随机数` 的签名。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerConfirm {
    pub sig: Signature,
}

/// 加入方的票据快到期，请权威重签一张；没有字段。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketRequest {}

/// 权威重签的票据；`session_pubkey` 与原来相同，`expires_at` 往后延。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketRenew {
    pub ticket: SessionTicket,
}

/// 加入方上报自己的 C1 候选地址；权威据此更新目录并回 `PEER_LIST`。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerEndpoint {
    pub endpoints: Vec<String>,
}

/// 权威给请求方的同房间对等方列表。目录里不含请求方自己。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerList {
    pub peers: Vec<PeerEntry>,
}

/// 目录里一个可拨号的对等方。`caps` 与 `session_pubkey` 来自它最近一次 `HELLO`。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerEntry {
    pub player: PlayerId,
    pub endpoints: Vec<String>,
    pub regions: Vec<RegionKey>,
    pub caps: CapabilityBitmap,
    pub session_pubkey: [u8; 32],
    /// 这个玩家绑定的长期身份公钥；还没绑定过身份时为 `None`。
    pub long_term_pubkey: Option<[u8; 32]>,
}

/// 加入方的长期签名公钥，以及对这次会话公钥的签名（证明持有长期私钥）。
/// 权威把它和当前会话的玩家绑定，之后用这把公钥验该玩家签的检查点。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LongTermIdentity {
    pub pubkey: [u8; 32],
    pub proof: Signature,
}

/// 清单条目的签名域前缀。
const MANIFEST_SIGN_DOMAIN: &[u8] = b"radionoise-manifest\0";

/// 清单条目类别。签名字节里带上它，条目签名不能挪到别的列表。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ManifestKind {
    Logic = 0,
    Asset = 1,
    Data = 2,
}

impl LogicEntry {
    /// 逻辑条目签名覆盖的字节：域前缀、类别，再是 id、blob、abi、hash 的 postcard 编码。
    pub fn signing_bytes(&self, kind: ManifestKind) -> Vec<u8> {
        let mut out = Vec::from(MANIFEST_SIGN_DOMAIN);
        out.push(kind as u8);
        out.extend_from_slice(
            &postcard::to_allocvec(&(self.logic_id.as_str(), self.blob, self.abi, self.hash))
                .expect("logic entry signing bytes encode"),
        );
        out
    }
}

impl BlobEntry {
    /// blob 条目签名覆盖的字节：域前缀、类别，再是 blob、size、hash 的 postcard 编码。
    pub fn signing_bytes(&self, kind: ManifestKind) -> Vec<u8> {
        let mut out = Vec::from(MANIFEST_SIGN_DOMAIN);
        out.push(kind as u8);
        out.extend_from_slice(
            &postcard::to_allocvec(&(self.blob, self.size, self.hash))
                .expect("blob entry signing bytes encode"),
        );
        out
    }
}

/// 一个玩家的长期身份公钥。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlayerIdentity {
    pub player: PlayerId,
    pub pubkey: [u8; 32],
}

/// 权威给加入方的已知玩家长期公钥表，包含已经离线的玩家。加入方用它核对离线作者签的检查点。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityList {
    pub identities: Vec<PlayerIdentity>,
}

/// 按类型装入对应结构的一条消息。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Hello(Hello),
    HelloAck(HelloAck),
    ManifestReq(ManifestReq),
    ManifestResp(ManifestResp),
    BlobReq(BlobReq),
    BlobChunk(BlobChunk),
    Grant(Grant),
    TickDigest(TickDigest),
    Revoke(Revoke),
    AssetReport(AssetReport),
    CheckpointTips(CheckpointTips),
    StateDelta(StateDelta),
    HandoverPrepare(HandoverPrepare),
    HandoverReady(HandoverReady),
    HandoverCommit(HandoverCommit),
    ChunkIndexReq(ChunkIndexReq),
    ChunkIndex(ChunkIndex),
    ChunkReq(ChunkReq),
    ChunkData(ChunkData),
    ResumeBegin(ResumeBegin),
    ResumeVerdict(ResumeVerdict),
    PatchReq(PatchReq),
    PatchResp(PatchResp),
    TickRequest(TickRequest),
    TickAck(TickAck),
    LeaseKeepalive(LeaseKeepalive),
    DivergenceReport(DivergenceReport),
    CheckpointList(CheckpointList),
    RollbackTo(RollbackTo),
    PeerHello(PeerHello),
    PeerAccept(PeerAccept),
    PeerConfirm(PeerConfirm),
    TicketRequest(TicketRequest),
    TicketRenew(TicketRenew),
    PeerEndpoint(PeerEndpoint),
    PeerList(PeerList),
    LongTermIdentity(LongTermIdentity),
    IdentityList(IdentityList),
    ManifestPrefetchReq(ManifestPrefetchReq),
}

impl Message {
    pub const fn kind(&self) -> MessageType {
        match self {
            Self::Hello(_) => MessageType::Hello,
            Self::HelloAck(_) => MessageType::HelloAck,
            Self::ManifestReq(_) => MessageType::ManifestReq,
            Self::ManifestResp(_) => MessageType::ManifestResp,
            Self::BlobReq(_) => MessageType::BlobReq,
            Self::BlobChunk(_) => MessageType::BlobChunk,
            Self::Grant(_) => MessageType::Grant,
            Self::TickDigest(_) => MessageType::TickDigest,
            Self::Revoke(_) => MessageType::Revoke,
            Self::AssetReport(_) => MessageType::AssetReport,
            Self::CheckpointTips(_) => MessageType::CheckpointTips,
            Self::StateDelta(_) => MessageType::StateDelta,
            Self::HandoverPrepare(_) => MessageType::HandoverPrepare,
            Self::HandoverReady(_) => MessageType::HandoverReady,
            Self::HandoverCommit(_) => MessageType::HandoverCommit,
            Self::ChunkIndexReq(_) => MessageType::ChunkIndexReq,
            Self::ChunkIndex(_) => MessageType::ChunkIndex,
            Self::ChunkReq(_) => MessageType::ChunkReq,
            Self::ChunkData(_) => MessageType::ChunkData,
            Self::ResumeBegin(_) => MessageType::ResumeBegin,
            Self::ResumeVerdict(_) => MessageType::ResumeVerdict,
            Self::PatchReq(_) => MessageType::PatchReq,
            Self::PatchResp(_) => MessageType::PatchResp,
            Self::TickRequest(_) => MessageType::TickRequest,
            Self::TickAck(_) => MessageType::TickAck,
            Self::LeaseKeepalive(_) => MessageType::LeaseKeepalive,
            Self::DivergenceReport(_) => MessageType::DivergenceReport,
            Self::CheckpointList(_) => MessageType::CheckpointList,
            Self::RollbackTo(_) => MessageType::RollbackTo,
            Self::PeerHello(_) => MessageType::PeerHello,
            Self::PeerAccept(_) => MessageType::PeerAccept,
            Self::PeerConfirm(_) => MessageType::PeerConfirm,
            Self::TicketRequest(_) => MessageType::TicketRequest,
            Self::TicketRenew(_) => MessageType::TicketRenew,
            Self::PeerEndpoint(_) => MessageType::PeerEndpoint,
            Self::PeerList(_) => MessageType::PeerList,
            Self::IdentityList(_) => MessageType::IdentityList,
            Self::LongTermIdentity(_) => MessageType::LongTermIdentity,
            Self::ManifestPrefetchReq(_) => MessageType::ManifestPrefetchReq,
        }
    }

    pub fn encode_payload(&self) -> Result<Vec<u8>, postcard::Error> {
        match self {
            Self::Hello(m) => postcard::to_allocvec(m),
            Self::HelloAck(m) => postcard::to_allocvec(m),
            Self::ManifestReq(m) => postcard::to_allocvec(m),
            Self::ManifestResp(m) => postcard::to_allocvec(m),
            Self::BlobReq(m) => postcard::to_allocvec(m),
            Self::BlobChunk(m) => postcard::to_allocvec(m),
            Self::Grant(m) => postcard::to_allocvec(m),
            Self::TickDigest(m) => postcard::to_allocvec(m),
            Self::Revoke(m) => postcard::to_allocvec(m),
            Self::AssetReport(m) => postcard::to_allocvec(m),
            Self::CheckpointTips(m) => postcard::to_allocvec(m),
            Self::StateDelta(m) => postcard::to_allocvec(m),
            Self::HandoverPrepare(m) => postcard::to_allocvec(m),
            Self::HandoverReady(m) => postcard::to_allocvec(m),
            Self::HandoverCommit(m) => postcard::to_allocvec(m),
            Self::ChunkIndexReq(m) => postcard::to_allocvec(m),
            Self::ChunkIndex(m) => postcard::to_allocvec(m),
            Self::ChunkReq(m) => postcard::to_allocvec(m),
            Self::ChunkData(m) => postcard::to_allocvec(m),
            Self::ResumeBegin(m) => postcard::to_allocvec(m),
            Self::ResumeVerdict(m) => postcard::to_allocvec(m),
            Self::PatchReq(m) => postcard::to_allocvec(m),
            Self::PatchResp(m) => postcard::to_allocvec(m),
            Self::TickRequest(m) => postcard::to_allocvec(m),
            Self::TickAck(m) => postcard::to_allocvec(m),
            Self::LeaseKeepalive(m) => postcard::to_allocvec(m),
            Self::DivergenceReport(m) => postcard::to_allocvec(m),
            Self::CheckpointList(m) => postcard::to_allocvec(m),
            Self::RollbackTo(m) => postcard::to_allocvec(m),
            Self::PeerHello(m) => postcard::to_allocvec(m),
            Self::PeerAccept(m) => postcard::to_allocvec(m),
            Self::PeerConfirm(m) => postcard::to_allocvec(m),
            Self::TicketRequest(m) => postcard::to_allocvec(m),
            Self::TicketRenew(m) => postcard::to_allocvec(m),
            Self::PeerEndpoint(m) => postcard::to_allocvec(m),
            Self::PeerList(m) => postcard::to_allocvec(m),
            Self::LongTermIdentity(m) => postcard::to_allocvec(m),
            Self::IdentityList(m) => postcard::to_allocvec(m),
            Self::ManifestPrefetchReq(m) => postcard::to_allocvec(m),
        }
    }

    pub fn decode(kind: MessageType, payload: &[u8]) -> Result<Self, postcard::Error> {
        Ok(match kind {
            MessageType::Hello => Self::Hello(postcard::from_bytes(payload)?),
            MessageType::HelloAck => Self::HelloAck(postcard::from_bytes(payload)?),
            MessageType::ManifestReq => Self::ManifestReq(postcard::from_bytes(payload)?),
            MessageType::ManifestResp => Self::ManifestResp(postcard::from_bytes(payload)?),
            MessageType::BlobReq => Self::BlobReq(postcard::from_bytes(payload)?),
            MessageType::BlobChunk => Self::BlobChunk(postcard::from_bytes(payload)?),
            MessageType::Grant => Self::Grant(postcard::from_bytes(payload)?),
            MessageType::TickDigest => Self::TickDigest(postcard::from_bytes(payload)?),
            MessageType::Revoke => Self::Revoke(postcard::from_bytes(payload)?),
            MessageType::AssetReport => Self::AssetReport(postcard::from_bytes(payload)?),
            MessageType::CheckpointTips => Self::CheckpointTips(postcard::from_bytes(payload)?),
            MessageType::StateDelta => Self::StateDelta(postcard::from_bytes(payload)?),
            MessageType::HandoverPrepare => Self::HandoverPrepare(postcard::from_bytes(payload)?),
            MessageType::HandoverReady => Self::HandoverReady(postcard::from_bytes(payload)?),
            MessageType::HandoverCommit => Self::HandoverCommit(postcard::from_bytes(payload)?),
            MessageType::ChunkIndexReq => Self::ChunkIndexReq(postcard::from_bytes(payload)?),
            MessageType::ChunkIndex => Self::ChunkIndex(postcard::from_bytes(payload)?),
            MessageType::ChunkReq => Self::ChunkReq(postcard::from_bytes(payload)?),
            MessageType::ChunkData => Self::ChunkData(postcard::from_bytes(payload)?),
            MessageType::ResumeBegin => Self::ResumeBegin(postcard::from_bytes(payload)?),
            MessageType::ResumeVerdict => Self::ResumeVerdict(postcard::from_bytes(payload)?),
            MessageType::PatchReq => Self::PatchReq(postcard::from_bytes(payload)?),
            MessageType::PatchResp => Self::PatchResp(postcard::from_bytes(payload)?),
            MessageType::TickRequest => Self::TickRequest(postcard::from_bytes(payload)?),
            MessageType::TickAck => Self::TickAck(postcard::from_bytes(payload)?),
            MessageType::LeaseKeepalive => {
                Self::LeaseKeepalive(postcard::from_bytes(payload)?)
            }
            MessageType::DivergenceReport => {
                Self::DivergenceReport(postcard::from_bytes(payload)?)
            }
            MessageType::CheckpointList => {
                Self::CheckpointList(postcard::from_bytes(payload)?)
            }
            MessageType::RollbackTo => Self::RollbackTo(postcard::from_bytes(payload)?),
            MessageType::PeerHello => Self::PeerHello(postcard::from_bytes(payload)?),
            MessageType::PeerAccept => Self::PeerAccept(postcard::from_bytes(payload)?),
            MessageType::PeerConfirm => Self::PeerConfirm(postcard::from_bytes(payload)?),
            MessageType::TicketRequest => Self::TicketRequest(postcard::from_bytes(payload)?),
            MessageType::TicketRenew => Self::TicketRenew(postcard::from_bytes(payload)?),
            MessageType::PeerEndpoint => Self::PeerEndpoint(postcard::from_bytes(payload)?),
            MessageType::PeerList => Self::PeerList(postcard::from_bytes(payload)?),
            MessageType::IdentityList => Self::IdentityList(postcard::from_bytes(payload)?),
            MessageType::LongTermIdentity => {
                Self::LongTermIdentity(postcard::from_bytes(payload)?)
            }
            MessageType::ManifestPrefetchReq => {
                Self::ManifestPrefetchReq(postcard::from_bytes(payload)?)
            }
        })
    }

    pub fn to_frame(&self, corr_id: u32) -> Result<Frame, FrameError> {
        Ok(Frame {
            kind: self.kind(),
            flags: 0,
            ver: FRAME_VERSION,
            corr_id,
            payload: self.encode_payload().map_err(FrameError::Payload)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello() -> Message {
        Message::Hello(Hello {
            protocol_version: 1,
            host_api_version: 0,
            content_schema_version: 1,
            world_format_version: 26,
            platform: Platform {
                os: "linux".into(),
                arch: "x86_64".into(),
            },
            cache_digest: [7; 32],
            caps: CapabilityBitmap::HOST.union(CapabilityBitmap::SEED),
            local_metrics: LocalMetrics {
                cpu_cores: 8,
                mem_mb: 16384,
                uplink_kbps: 50000,
                nat_type: NatType::Open,
            },
            session_pubkey: [0; 32],
        })
    }

    #[test]
    fn hello_roundtrip_through_frame() {
        let message = hello();
        let frame = message.to_frame(9).unwrap();
        let bytes = frame.encode().unwrap();
        let decoded = Frame::decode(&bytes).unwrap();
        assert_eq!(decoded.corr_id, 9);
        assert_eq!(decoded.message().unwrap(), message);
    }

    #[test]
    fn manifest_resp_roundtrip() {
        let message = Message::ManifestResp(ManifestResp {
            logic: vec![LogicEntry {
                logic_id: "radionoise:core".into(),
                blob: BlobId([1; 32]),
                abi: 1,
                hash: [2; 32],
                sig: Signature([3; 64]),
            }],
            assets: vec![BlobEntry {
                blob: BlobId([4; 32]),
                size: 1024,
                hash: [5; 32],
                sig: Signature([6; 64]),
            }],
            data: Vec::new(),
            removed: vec![BlobId([8; 32])],
            sig: Signature([0; 64]),
        });
        let bytes = message.encode_payload().unwrap();
        assert_eq!(Message::decode(message.kind(), &bytes).unwrap(), message);
    }

    #[test]
    fn blob_chunk_roundtrip() {
        let message = Message::BlobChunk(BlobChunk {
            blob: BlobId([9; 32]),
            offset: 4096,
            data: vec![1, 2, 3, 4],
            last: true,
        });
        let bytes = message.encode_payload().unwrap();
        assert_eq!(Message::decode(message.kind(), &bytes).unwrap(), message);
    }

    #[test]
    fn all_kinds_map_to_control_channel() {
        for code in 1..=12 {
            let kind = MessageType::from_code(code).unwrap();
            assert_eq!(kind.channel(), Channel::Control);
        }
    }

    #[test]
    fn tick_digest_roundtrip() {
        let message = Message::TickDigest(TickDigest {
            region: RegionKey { x: 3, z: -2 },
            epoch: 7,
            tick: 1234,
            state_hash: [0xab; 32],
            counts: DigestCounts {
                blocks_changed: 5,
                entities: 11,
                fluid_ticks: 2,
                block_ticks: 17,
            },
            sig: Signature([0xcd; 64]),
        });
        let bytes = message.encode_payload().unwrap();
        assert_eq!(Message::decode(message.kind(), &bytes).unwrap(), message);
    }

    #[test]
    fn revoke_roundtrip() {
        let message = Message::Revoke(Revoke {
            region: RegionKey { x: -1, z: 4 },
            epoch: 9,
        });
        let bytes = message.encode_payload().unwrap();
        assert_eq!(Message::decode(message.kind(), &bytes).unwrap(), message);
        assert_eq!(message.kind().channel(), Channel::Control);
    }

    #[test]
    fn asset_report_roundtrip() {
        let message = Message::AssetReport(AssetReport {
            assets: vec![BlobId([0x11; 32])],
            applied: false,
            detail: "missing blob".into(),
        });
        let bytes = message.encode_payload().unwrap();
        assert_eq!(Message::decode(message.kind(), &bytes).unwrap(), message);
        assert_eq!(message.kind().channel(), Channel::Control);
    }

    #[test]
    fn checkpoint_tips_roundtrip() {
        let checkpoint = Checkpoint {
            region: RegionKey { x: 2, z: -1 },
            epoch: 4,
            tick: 1200,
            parents: vec![BlobId([0x22; 32])],
            tree: BlobId([0x33; 32]),
            state_hash: [0x44; 32],
            created_ms: 1_900_000_000_000,
            author: PlayerId([0x55; 16]),
            author_pubkey: [0; 32],
            sig: Signature([0x66; 64]),
        };
        let message = Message::CheckpointTips(CheckpointTips {
            region: RegionKey { x: 2, z: -1 },
            tips: vec![checkpoint],
        });
        let bytes = message.encode_payload().unwrap();
        assert_eq!(Message::decode(message.kind(), &bytes).unwrap(), message);
        assert_eq!(message.kind().channel(), Channel::Control);
    }

    #[test]
    fn state_delta_roundtrip() {
        use crate::checkpoint::ChunkPos;
        let delta = StateDelta {
            region: RegionKey { x: 1, z: -2 },
            epoch: 5,
            from_tick: 40,
            to_tick: 41,
            changes: vec![TreeEntry {
                chunk: ChunkPos { x: 3, z: 4 },
                blob: BlobId([0x77; 32]),
                state: [0x88; 32],
            }],
        };
        let message = Message::StateDelta(delta);
        let bytes = message.encode_payload().unwrap();
        assert_eq!(Message::decode(message.kind(), &bytes).unwrap(), message);
        assert_eq!(message.kind().code(), 12);
    }

    #[test]
    fn handover_messages_roundtrip_on_the_peer_channel() {
        let entity = EntityId([0x31; 16]);
        let messages = [
            Message::HandoverPrepare(HandoverPrepare {
                entity,
                state: vec![1, 2, 3],
                from_epoch: 4,
                to_epoch: 5,
            }),
            Message::HandoverReady(HandoverReady {
                entity,
                to_epoch: 5,
            }),
            Message::HandoverCommit(HandoverCommit {
                entity,
                final_state: vec![4, 5, 6],
                last_tick: 900,
                to_epoch: 5,
            }),
        ];
        let codes = [13, 14, 15];
        for (message, code) in messages.iter().zip(codes) {
            let bytes = message.encode_payload().unwrap();
            assert_eq!(Message::decode(message.kind(), &bytes).unwrap(), *message);
            assert_eq!(message.kind().code(), code);
            assert_eq!(message.kind().channel(), Channel::Peer);
        }
    }

    #[test]
    fn chunk_messages_roundtrip_on_the_control_channel() {
        let blob = BlobId([0x10; 32]);
        let chunk = BlobId([0x20; 32]);
        let messages = [
            Message::ChunkIndexReq(ChunkIndexReq { blob }),
            Message::ChunkIndex(ChunkIndex {
                blob,
                total_len: 123_456,
                chunks: vec![chunk, BlobId([0x30; 32])],
            }),
            Message::ChunkReq(ChunkReq {
                blob,
                chunks: vec![chunk],
            }),
            Message::ChunkData(ChunkData {
                blob,
                chunk,
                data: vec![1, 2, 3],
            }),
        ];
        let codes = [16, 17, 18, 19];
        for (message, code) in messages.iter().zip(codes) {
            let bytes = message.encode_payload().unwrap();
            assert_eq!(Message::decode(message.kind(), &bytes).unwrap(), *message);
            assert_eq!(message.kind().code(), code);
            assert_eq!(message.kind().channel(), Channel::Control);
        }
    }

    #[test]
    fn resume_messages_roundtrip() {
        let begin = ResumeBegin {
            room_id: RoomId([0x41; 16]),
            last_seen_epoch: 3,
            wal_summary: vec![ResumeRange {
                region: RegionKey { x: 1, z: -1 },
                epoch: 3,
                from_seq: 5,
                to_seq: 9,
            }],
        };
        let message = Message::ResumeBegin(begin);
        let bytes = message.encode_payload().unwrap();
        assert_eq!(Message::decode(message.kind(), &bytes).unwrap(), message);
        assert_eq!(message.kind().code(), 20);

        for decision in [
            ResumeDecision::Accept,
            ResumeDecision::Partial { from_seq: 4 },
            ResumeDecision::Reject {
                rollback_to_tick: 1200,
            },
        ] {
            let message = Message::ResumeVerdict(ResumeVerdict { decision });
            let bytes = message.encode_payload().unwrap();
            assert_eq!(Message::decode(message.kind(), &bytes).unwrap(), message);
            assert_eq!(message.kind().code(), 21);
        }
    }

    #[test]
    fn patch_messages_roundtrip() {
        use crate::patch::diff;

        let patch = diff(b"base-bytes", b"target-bytes");
        let base = BlobId([0x11; 32]);
        let blob = BlobId([0x22; 32]);
        let messages = [
            Message::PatchReq(PatchReq { base, blob }),
            Message::PatchResp(PatchResp {
                base,
                blob,
                patch: Some(patch),
            }),
            Message::PatchResp(PatchResp {
                base,
                blob,
                patch: None,
            }),
        ];
        let codes = [22, 23, 23];
        for (message, code) in messages.iter().zip(codes) {
            let bytes = message.encode_payload().unwrap();
            assert_eq!(Message::decode(message.kind(), &bytes).unwrap(), *message);
            assert_eq!(message.kind().code(), code);
            assert_eq!(message.kind().channel(), Channel::Control);
        }
    }

    #[test]
    fn manifest_prefetch_request_roundtrips() {
        let message = Message::ManifestPrefetchReq(ManifestPrefetchReq {});
        let payload = message.encode_payload().unwrap();
        assert!(payload.is_empty());
        let decoded = Message::decode(MessageType::ManifestPrefetchReq, &payload).unwrap();
        assert_eq!(decoded, message);
        assert_eq!(MessageType::from_code(39), Some(MessageType::ManifestPrefetchReq));
        assert_eq!(MessageType::ManifestPrefetchReq.channel(), Channel::Control);
    }

    #[test]
    fn tick_action_messages_roundtrip() {
        let region = RegionKey { x: 1, z: 2 };
        let request = Message::TickRequest(TickRequest {
            region,
            epoch: 5,
            seq: 3,
            tick: 900,
            action: vec![1, 2, 3],
        });
        let bytes = request.encode_payload().unwrap();
        assert_eq!(Message::decode(request.kind(), &bytes).unwrap(), request);
        assert_eq!(request.kind().code(), 24);
        assert_eq!(request.kind().channel(), Channel::Control);

        let ack = Message::TickAck(TickAck {
            region,
            epoch: 5,
            seq: 3,
            accepted: false,
        });
        let bytes = ack.encode_payload().unwrap();
        assert_eq!(Message::decode(ack.kind(), &bytes).unwrap(), ack);
        assert_eq!(ack.kind().code(), 25);
        assert_eq!(ack.kind().channel(), Channel::Control);
    }

    #[test]
    fn lease_keepalive_roundtrips() {
        let region = RegionKey { x: -2, z: 3 };
        let message = Message::LeaseKeepalive(LeaseKeepalive { region, epoch: 4 });
        let bytes = message.encode_payload().unwrap();
        assert_eq!(Message::decode(message.kind(), &bytes).unwrap(), message);
        assert_eq!(message.kind().code(), 26);
        assert_eq!(message.kind().channel(), Channel::Control);
    }

    #[test]
    fn divergence_messages_roundtrip() {
        let region = RegionKey { x: -2, z: 3 };
        let report = Message::DivergenceReport(DivergenceReport {
            region,
            epoch: 4,
            from_tick: 1240,
            authority_hash: [9; 32],
        });
        let bytes = report.encode_payload().unwrap();
        assert_eq!(Message::decode(report.kind(), &bytes).unwrap(), report);
        assert_eq!(report.kind().code(), 27);
        assert_eq!(report.kind().channel(), Channel::Control);

        let list = Message::CheckpointList(CheckpointList {
            region,
            epoch: 4,
            marks: vec![
                CheckpointMark {
                    tick: 1200,
                    hash: [7; 32],
                },
                CheckpointMark {
                    tick: 640,
                    hash: [5; 32],
                },
            ],
        });
        let bytes = list.encode_payload().unwrap();
        assert_eq!(Message::decode(list.kind(), &bytes).unwrap(), list);
        assert_eq!(list.kind().code(), 28);
        assert_eq!(list.kind().channel(), Channel::Control);

        let rollback = Message::RollbackTo(RollbackTo {
            region,
            epoch: 4,
            tick: 1200,
            blob: BlobId([3; 32]),
        });
        let bytes = rollback.encode_payload().unwrap();
        assert_eq!(Message::decode(rollback.kind(), &bytes).unwrap(), rollback);
        assert_eq!(rollback.kind().code(), 29);
        assert_eq!(rollback.kind().channel(), Channel::Control);
    }

    #[test]
    fn peer_handshake_messages_roundtrip() {
        let ticket = SessionTicket {
            uuid: PlayerId([1; 16]),
            room_id: RoomId([2; 16]),
            epoch: 1,
            session_pubkey: [3; 32],
            expires_at: 100,
            caps: CapabilityBitmap::HOST,
            sig: Signature([4; 64]),
        };
        let messages = [
            Message::PeerHello(PeerHello {
                ticket: ticket.clone(),
                nonce: [5; 32],
                sig: Signature([6; 64]),
            }),
            Message::PeerAccept(PeerAccept {
                ticket,
                nonce: [7; 32],
                sig: Signature([8; 64]),
            }),
            Message::PeerConfirm(PeerConfirm {
                sig: Signature([9; 64]),
            }),
        ];
        for (message, code) in messages.into_iter().zip([30u16, 31, 32]) {
            let payload = message.encode_payload().unwrap();
            assert_eq!(Message::decode(message.kind(), &payload).unwrap(), message);
            assert_eq!(message.kind().code(), code);
            assert_eq!(message.kind().channel(), Channel::Peer);
            assert_eq!(MessageType::from_code(code), Some(message.kind()));
        }
    }

    #[test]
    fn ticket_renewal_messages_roundtrip() {
        let renew = Message::TicketRenew(TicketRenew {
            ticket: SessionTicket {
                uuid: PlayerId([1; 16]),
                room_id: RoomId([2; 16]),
                epoch: 1,
                session_pubkey: [3; 32],
                expires_at: 100,
                caps: CapabilityBitmap::HOST,
                sig: Signature([4; 64]),
            },
        });
        let request = Message::TicketRequest(TicketRequest {});
        for (message, code) in [(request, 33u16), (renew, 34)] {
            let payload = message.encode_payload().unwrap();
            assert_eq!(Message::decode(message.kind(), &payload).unwrap(), message);
            assert_eq!(message.kind().code(), code);
            assert_eq!(message.kind().channel(), Channel::Control);
            assert_eq!(MessageType::from_code(code), Some(message.kind()));
        }
    }

    #[test]
    fn peer_discovery_messages_roundtrip() {
        let announce = Message::PeerEndpoint(PeerEndpoint {
            endpoints: vec!["127.0.0.1:25570".into()],
        });
        let list = Message::PeerList(PeerList {
            peers: vec![PeerEntry {
                player: PlayerId([5; 16]),
                endpoints: vec!["[::1]:25571".into()],
                regions: vec![RegionKey { x: 1, z: -2 }],
                caps: CapabilityBitmap::HOST.union(CapabilityBitmap::SEED),
                session_pubkey: [6; 32],
                long_term_pubkey: None,
            }],
        });
        for (message, code) in [(announce, 35u16), (list, 36)] {
            let payload = message.encode_payload().unwrap();
            assert_eq!(Message::decode(message.kind(), &payload).unwrap(), message);
            assert_eq!(message.kind().code(), code);
            assert_eq!(message.kind().channel(), Channel::Control);
            assert_eq!(MessageType::from_code(code), Some(message.kind()));
        }
    }

    #[test]
    fn identity_list_roundtrips() {
        let message = Message::IdentityList(IdentityList {
            identities: vec![PlayerIdentity {
                player: PlayerId([0x12; 16]),
                pubkey: [0x34; 32],
            }],
        });
        let payload = message.encode_payload().unwrap();
        assert_eq!(
            Message::decode(message.kind(), &payload).unwrap(),
            message
        );
        assert_eq!(message.kind().code(), 38);
        assert_eq!(message.kind().channel(), Channel::Control);
        assert_eq!(MessageType::from_code(38), Some(MessageType::IdentityList));
    }

    #[test]
    fn long_term_identity_roundtrips() {
        let message = Message::LongTermIdentity(LongTermIdentity {
            pubkey: [7; 32],
            proof: Signature([8; 64]),
        });
        let payload = message.encode_payload().unwrap();
        assert_eq!(Message::decode(message.kind(), &payload).unwrap(), message);
        assert_eq!(message.kind().code(), 37);
        assert_eq!(message.kind().channel(), Channel::Control);
        assert_eq!(MessageType::from_code(37), Some(message.kind()));
    }

    #[test]
    fn manifest_entry_signing_bytes_cover_kind_and_fields() {
        let entry = BlobEntry {
            blob: BlobId([1; 32]),
            size: 10,
            hash: [2; 32],
            sig: Signature([3; 64]),
        };
        let base = entry.signing_bytes(ManifestKind::Asset);
        assert_ne!(base, entry.signing_bytes(ManifestKind::Data));
        let mut changed = entry.clone();
        changed.size += 1;
        assert_ne!(base, changed.signing_bytes(ManifestKind::Asset));
        let logic = LogicEntry {
            logic_id: "radionoise:core".into(),
            blob: BlobId([1; 32]),
            abi: 1,
            hash: [2; 32],
            sig: Signature([3; 64]),
        };
        let logic_bytes = logic.signing_bytes(ManifestKind::Logic);
        assert_ne!(logic_bytes, logic.signing_bytes(ManifestKind::Data));
        let mut other = logic.clone();
        other.abi += 1;
        assert_ne!(logic_bytes, other.signing_bytes(ManifestKind::Logic));
    }

    #[test]
    fn manifest_response_signing_bytes_cover_removed() {
        let base = ManifestResp {
            logic: Vec::new(),
            assets: Vec::new(),
            data: Vec::new(),
            removed: vec![BlobId([1; 32])],
            sig: Signature([0; 64]),
        };
        let mut more = base.clone();
        more.removed.push(BlobId([2; 32]));
        assert_ne!(base.signing_bytes(), more.signing_bytes());
        let mut signed = base.clone();
        signed.sig = Signature([9; 64]);
        assert_eq!(base.signing_bytes(), signed.signing_bytes());
    }

    #[test]
    fn capability_bitmap() {
        let bits = CapabilityBitmap::HOST.union(CapabilityBitmap::RELAY);
        assert!(bits.contains(CapabilityBitmap::HOST));
        assert!(bits.contains(CapabilityBitmap::RELAY));
        assert!(!bits.contains(CapabilityBitmap::SEED));
        assert!(!bits.contains(CapabilityBitmap::BATCH));
        assert!(!bits.contains(CapabilityBitmap::COMPRESS));
        assert!(!CapabilityBitmap::NONE.contains(CapabilityBitmap::HOST));
    }
}
