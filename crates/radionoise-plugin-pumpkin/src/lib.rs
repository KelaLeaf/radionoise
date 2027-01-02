//! RADIONOISE 的 Pumpkin 插件入口。
//!
//! P1：权威侧逻辑跑在插件里，C0 通道走 Minecraft 自定义载荷 `radionoise:c0`。
//! 每个玩家一条独立的 `AuthorityCore`，会话跨重连与进程重启保留在内存和玩家持久数据里。
#![cfg(target_family = "wasm")]

use std::collections::HashSet;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use pumpkin_plugin_api::events::{
    EventHandler, EventPriority, EventRef, PlayerCustomPayloadEvent, PlayerLeaveEvent,
};
use pumpkin_plugin_api::persistent_data::{PersistentDataHolder, byte_array_tree};
use pumpkin_plugin_api::wit::pumpkin::plugin::common::{NbtTag, NbtTree};
use pumpkin_plugin_api::{
    Context, Player, Plugin, PluginMetadata, Result, Server, World, register_plugin,
};
use radionoise_core::discovery::PeerDirectory;
use radionoise_core::host::Host;
use radionoise_core::state::RetentionPolicy;
use radionoise_core::{AuthorityConfig, AuthorityCore, KnownMissing, RegionClaims};
use radionoise_wire::checkpoint::Tree;
use radionoise_wire::compress::{BatchCompressor, BatchDecompressor};
use radionoise_wire::messages::{
    BlobEntry, BlobId, CapabilityBitmap, Channel, Epoch, IdentityList, Lease, ManifestResp, Message,
    PeerEndpoint, PeerList, PlayerId, PlayerIdentity, RegionKey, RoomId, Signature,
};

/// 未压缩的控制通道载荷。
const CHANNEL: &str = "radionoise:c0";
/// 持久压缩流通道。
const CHANNEL_COMPRESSED: &str = "radionoise:c0b";
/// 合并发送时一个自定义载荷的字节上限。超过上限的单个帧仍单独发。
const MAX_PAYLOAD_BYTES: usize = 64 * 1024;
/// 小于这个字节数的载荷走原通道，压缩收益不够填 sync flush 的开销。
const MIN_COMPRESS_BYTES: usize = 32;
/// 探针取值；真实值由内核的 world_format_version 报告。
const WORLD_FORMAT_VERSION: u64 = 26;
/// 同一服务器上所有玩家的会话共用一个房间标识，对等方的票据才能互验。
const ROOM_ID: [u8; 16] = *b"radionoise-room1";
/// 玩家持久数据里放权威会话快照的名字空间与键。
const SESSION_DATA_NAMESPACE: &str = "radionoise";
const SESSION_DATA_KEY: &str = "authority";
/// 玩家持久数据里权威已知缺失清单的键。
const MISSING_DATA_KEY: &str = "missing";
/// 玩家持久数据里长期身份公钥的键（32 字节）。
const IDENTITY_DATA_KEY: &str = "identity";
/// 新租约的时长；续期沿用 `AuthorityConfig.lease_ttl_ms`。
const LEASE_TTL_MS: u64 = 60_000;
/// blob 缓存的默认容量上限（字节）。数据目录里的 `cache-budget` 文件可覆盖。
const DEFAULT_CACHE_BUDGET_BYTES: u64 = 512 * 1024 * 1024;
/// 新写入的 blob 在进入淘汰候选前至少保留这么久；检查点周期是 30 秒，留出几轮让引用文件先更新。
const CACHE_EVICT_GRACE_MS: u64 = 120_000;
/// 一个区域每边的区块数，与 host-probe 的 128 方块区域一致。
const REGION_CHUNKS: i32 = 8;
/// 一个区块每边的方块数。
const CHUNK_BLOCKS: f64 = 16.0;
/// 内核补丁用世界自定义数据把实时摘要交给插件；命名空间是 `radionoise`。
const STATE_HASH_NAMESPACE: &str = "radionoise";

fn snapshot_tree(bytes: &[u8]) -> NbtTree {
    byte_array_tree(bytes.iter().map(|byte| *byte as i8).collect())
}

fn tree_bytes(tree: &NbtTree) -> Option<Vec<u8>> {
    match tree.tags.get(tree.root as usize)? {
        NbtTag::ByteArray(bytes) => Some(bytes.iter().map(|byte| *byte as u8).collect()),
        _ => None,
    }
}

struct PeerConnection {
    core: AuthorityCore,
    compressor: BatchCompressor,
    decompressor: BatchDecompressor,
    /// 最近一次算进玩家数据的快照；状态没变就不重复写。
    persisted: Vec<u8>,
    /// 收到过 MANIFEST_REQ，客户端已经能处理 GRANT；这之后才按位置维护租约。
    manifest_received: bool,
    /// 这条连接已经记过摘要一致的 (区域, epoch)。
    digest_matched: Vec<(RegionKey, Epoch)>,
    /// 恢复时读到的已知缺失清单，客户端 Ready 后按它补拉。
    pending_missing: Vec<BlobId>,
    /// 还在补拉内容时记下当前缺失的 blob 数，拉完打一条日志。
    watching_missing: bool,
    missing_count: usize,
    /// 已经为这条连接记过长期身份绑定。
    longterm_logged: bool,
    /// 上次记日志时权威丢掉的签名不合格检查点数。
    rejected_checkpoints: u64,
    /// 上次记日志时权威拒绝的长期身份绑定次数。
    identity_rejections: u64,
}

impl PeerConnection {
    fn new(core: AuthorityCore, persisted: Vec<u8>, manifest_received: bool) -> Self {
        let rejected_checkpoints = core.rejected_checkpoint_count();
        let identity_rejections = core.rejected_identity_count();
        Self {
            core,
            compressor: BatchCompressor::new(),
            decompressor: BatchDecompressor::new(),
            persisted,
            manifest_received,
            digest_matched: Vec::new(),
            pending_missing: Vec::new(),
            watching_missing: false,
            missing_count: 0,
            longterm_logged: false,
            rejected_checkpoints,
            identity_rejections,
        }
    }
}

/// 检查点 tip 引用但本机还没有的 blob 数（不含拉取中的对象）。
fn missing_content_count(core: &AuthorityCore) -> usize {
    core.missing_content().len()
}

/// 清单里的全部 blob：tip 引用缺失的与上次停服时还在拉取的。
fn missing_blobs(report: &KnownMissing) -> Vec<BlobId> {
    let mut blobs: Vec<BlobId> = report
        .regions
        .iter()
        .flat_map(|region| region.blobs.iter().copied())
        .collect();
    blobs.extend(report.pulls.iter().copied());
    blobs.sort_by_key(|blob| blob.0);
    blobs.dedup();
    blobs
}

/// 每个玩家一条权威连接与一条压缩流。
static CONNECTIONS: Mutex<Vec<(PlayerId, PeerConnection)>> = Mutex::new(Vec::new());
/// 离开的玩家最近用过的权威核心；重连时取回，租约、已接受序号与 tick 队列不丢。
static DORMANT: Mutex<Vec<(PlayerId, AuthorityCore)>> = Mutex::new(Vec::new());
/// 休眠表上限，超出丢最早的。
const MAX_DORMANT: usize = 32;

fn take_dormant(id: PlayerId) -> Option<AuthorityCore> {
    let mut dormant = DORMANT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    dormant
        .iter()
        .position(|(pid, _)| *pid == id)
        .map(|index| dormant.remove(index).1)
}

/// 各区域当前归属。单线程插件用一张小表；租约到期后自动算空闲，epoch 保留。
static REGION_CLAIMS: Mutex<RegionClaims> = Mutex::new(RegionClaims::new());
/// 归属表副本在玩家数据里的键。
const REGION_CLAIMS_KEY: &str = "regions";
/// 最近一次写进玩家数据的归属表字节。
static LAST_CLAIMS: Mutex<Vec<u8>> = Mutex::new(Vec::new());
/// 插件数据目录（guest 侧挂载名）；服务端重启后从这里的 blob 缓存恢复权威内容。
static DATA_FOLDER: Mutex<String> = Mutex::new(String::new());
/// 进程内所有玩家的权威会话共用同一把票据签名密钥；玩家之间靠它互验票据。
static AUTHORITY_SEED: Mutex<Option<[u8; 32]>> = Mutex::new(None);
/// 跨玩家共享的对等发现目录；每个玩家的 `AuthorityCore` 只持有自己的会话。
static PEER_DIRECTORY: Mutex<PeerDirectory> = Mutex::new(PeerDirectory::new());
/// 已知玩家的长期身份公钥（含离线玩家）；数据目录 identities 里持久化。
static KNOWN_IDENTITIES: Mutex<Vec<(PlayerId, [u8; 32])>> = Mutex::new(Vec::new());

fn identities_path() -> Option<std::path::PathBuf> {
    Some(data_folder()?.join("identities"))
}

/// 启动时读已知玩家公钥；文件损坏时从空表开始，之后接入的玩家会重新登记。
fn load_identities() {
    let Some(path) = identities_path() else {
        return;
    };
    let Ok(bytes) = std::fs::read(&path) else {
        return;
    };
    match serde_json::from_slice::<Vec<(PlayerId, [u8; 32])>>(&bytes) {
        Ok(list) => {
            let count = list.len();
            *KNOWN_IDENTITIES
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = list;
            tracing::info!("radionoise: loaded {count} known player identities");
        }
        Err(_) => tracing::warn!("radionoise: unusable identities file"),
    }
}

/// 记下玩家的长期公钥并落盘；没变化时不写文件。
fn remember_identity(player: PlayerId, pubkey: [u8; 32], name: &str) {
    let list = {
        let mut guard = KNOWN_IDENTITIES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.iter_mut().find(|(id, _)| *id == player) {
            Some((_, existing)) => {
                if *existing == pubkey {
                    return;
                }
                *existing = pubkey;
            }
            None => guard.push((player, pubkey)),
        }
        guard.clone()
    };
    let Some(path) = identities_path() else {
        return;
    };
    match serde_json::to_vec(&list)
        .map_err(|error| error.to_string())
        .and_then(|bytes| std::fs::write(&path, bytes).map_err(|error| error.to_string()))
    {
        Ok(()) => tracing::info!(
            "radionoise: recorded long-term identity for {name} ({} known)",
            list.len()
        ),
        Err(error) => tracing::warn!("radionoise: cannot write identities: {error}"),
    }
}

/// 下发给加入方的已知玩家公钥表，按玩家排序。
fn known_identities() -> Vec<PlayerIdentity> {
    let mut list = KNOWN_IDENTITIES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    list.sort_by_key(|(id, _)| id.0);
    list.into_iter()
        .map(|(player, pubkey)| PlayerIdentity { player, pubkey })
        .collect()
}

fn claims() -> std::sync::MutexGuard<'static, RegionClaims> {
    REGION_CLAIMS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn last_claims() -> std::sync::MutexGuard<'static, Vec<u8>> {
    LAST_CLAIMS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn peer_directory() -> std::sync::MutexGuard<'static, PeerDirectory> {
    PEER_DIRECTORY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// 宿主提供随机 v4 UUID，一次 16 字节。
fn fill_random(out: &mut [u8]) {
    let mut filled = 0usize;
    while filled < out.len() {
        let id = pumpkin_plugin_api::uuid::generate();
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&id.high.to_le_bytes());
        bytes[8..].copy_from_slice(&id.low.to_le_bytes());
        let take = (out.len() - filled).min(bytes.len());
        out[filled..filled + take].copy_from_slice(&bytes[..take]);
        filled += take;
    }
}

/// 权威票据签名种子；第一次用到时从数据目录读取或生成，所有玩家会话共用，重启后不变。
fn authority_seed() -> [u8; 32] {
    let mut guard = AUTHORITY_SEED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(seed) = *guard {
        return seed;
    }
    let seed = load_or_create_ticket_seed();
    *guard = Some(seed);
    seed
}

/// 读数据目录的 ticket-seed（64 位 hex）；没有或损坏时生成并写回。
fn load_or_create_ticket_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    let Some(folder) = data_folder() else {
        fill_random(&mut seed);
        return seed;
    };
    let path = folder.join("ticket-seed");
    if let Ok(text) = std::fs::read_to_string(&path) {
        if let Some(existing) = parse_hex32(text.trim()) {
            tracing::info!("radionoise: loaded authority ticket seed from data folder");
            return existing;
        }
        tracing::warn!("radionoise: ticket seed file is unreadable, generating a new one");
    }
    fill_random(&mut seed);
    match std::fs::create_dir_all(&folder)
        .and_then(|_| std::fs::write(&path, format!("{}\n", hex(&seed))))
    {
        Ok(()) => tracing::info!("radionoise: generated authority ticket seed in data folder"),
        Err(error) => tracing::warn!("radionoise: cannot write ticket seed: {error}"),
    }
    seed
}

/// 登记玩家上报的 C1 候选地址，并把当前能拨的其他对等方回给它。
fn handle_peer_endpoint(
    core: &AuthorityCore,
    player: PlayerId,
    name: &str,
    corr_id: u32,
    announce: &PeerEndpoint,
    sink: &mut FrameSink,
    now: u64,
) {
    let regions: Vec<RegionKey> = core
        .active_leases()
        .into_iter()
        .map(|lease| lease.region)
        .collect();
    let mut directory = peer_directory();
    let before = directory.endpoints(player);
    let kept = directory.announce(
        player,
        &announce.endpoints,
        regions,
        core.client_caps(),
        core.client_session_pubkey(),
        now,
    );
    directory.set_identity(player, core.player_longterm_pubkey());
    if kept != before {
        if kept.is_empty() {
            tracing::info!("radionoise: {name} cleared its C1 endpoints");
        } else {
            tracing::info!("radionoise: {name} announced {} C1 endpoints", kept.len());
        }
    }
    let peers = directory.list(player, now);
    drop(directory);
    sink.send(Channel::Control, corr_id, Message::PeerList(PeerList { peers }));
    sink.send(
        Channel::Control,
        corr_id,
        Message::IdentityList(IdentityList {
            identities: known_identities(),
        }),
    );
}

/// 连接还在时刷新目录里的区域与时间；没有上报过地址的玩家不入目录。
fn refresh_peer_directory(core: &AuthorityCore, player: PlayerId, now: u64) {
    let regions: Vec<RegionKey> = core
        .active_leases()
        .into_iter()
        .map(|lease| lease.region)
        .collect();
    peer_directory().refresh(
        player,
        regions,
        core.client_caps(),
        core.client_session_pubkey(),
        now,
    );
    peer_directory().set_identity(player, core.player_longterm_pubkey());
}

fn wall_clock_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// 玩家所在方块坐标对应的区域：先按 16 方块切成区块，再按 8 区块合成区域。
fn region_at(x: f64, z: f64) -> RegionKey {
    let chunk_x = (x / CHUNK_BLOCKS).floor() as i32;
    let chunk_z = (z / CHUNK_BLOCKS).floor() as i32;
    RegionKey {
        x: chunk_x.div_euclid(REGION_CHUNKS),
        z: chunk_z.div_euclid(REGION_CHUNKS),
    }
}

/// 把已经授予的租约登记到全局归属表；区域被别人占着且未过期时返回 false。
fn adopt_claim(lease: &Lease, now: i64) -> bool {
    claims().adopt(lease, now)
}

/// 把自己的区域记为空闲，保留发过的 epoch；区域已归别人时不改归属与到期时间。
fn release_claim(region: RegionKey, owner: PlayerId, epoch: u64) {
    claims().release(region, owner, epoch);
}

/// 区域空闲时给出下一个 epoch 并占住；被别人占着且未过期时返回 None。
fn reserve_claim(
    region: RegionKey,
    owner: PlayerId,
    core_issued: Option<u64>,
    now: i64,
    ttl: i64,
) -> Option<u64> {
    claims().reserve(region, owner, core_issued, now, ttl)
}

/// 按玩家所在区块维护租约：离开当前区域就撤回；当前区域没有就申请，已有就登记到全局表。
/// 客户端还在握手或拉取时（`allow_revoke` 为 false）只发新授予，避免在非 Ready 状态发 `REVOKE`。
/// 返回这次撤回的区域，调用方可以马上交给就在区域里的其他玩家。
fn sync_leases(
    core: &mut AuthorityCore,
    host: &mut impl Host,
    player: PlayerId,
    position: (f64, f64, f64),
    now: i64,
    allow_revoke: bool,
) -> Vec<RegionKey> {
    let region = region_at(position.0, position.2);
    let ttl = core.lease_ttl_ms() as i64;
    let mut revoked = Vec::new();

    if allow_revoke {
        let stale: Vec<RegionKey> = core
            .active_leases()
            .into_iter()
            .filter(|lease| lease.region != region)
            .map(|lease| lease.region)
            .collect();
        for old in stale {
            if let Some(epoch) = core.revoke(host, old) {
                release_claim(old, player, epoch);
                tracing::info!("radionoise: revoked region ({}, {})", old.x, old.z);
                revoked.push(old);
            }
        }
    }

    if let Some(lease) = core.active_lease(region).cloned() {
        if lease.owner_uuid == player {
            if lease.expires_at > now {
                // 剩余不到一半就续期，epoch 不变。客户端重连后加载世界期间租约能保持有效。
                if lease.expires_at - now < ttl / 2
                    && core.renew(host, region, player, now.saturating_add(ttl))
                {
                    tracing::debug!(
                        "radionoise: renewed region ({}, {}) epoch {} expires_at {}",
                        region.x,
                        region.z,
                        lease.epoch,
                        now.saturating_add(ttl)
                    );
                }
                if let Some(current) = core.active_lease(region).cloned() {
                    adopt_claim(&current, now);
                }
                return revoked;
            }
            // 自己的租约已经过期：清掉它，下面用更大的 epoch 重新授予。
            core.expire_leases(now as u64);
        } else {
            if allow_revoke && core.revoke(host, region).is_some() {
                // 归属表里区域已归别人，撤掉这条连接手里的旧租约；归属表里的记录不动。
                tracing::info!(
                    "radionoise: dropped stale region ({}, {})",
                    region.x,
                    region.z
                );
            }
            return revoked;
        }
    }

    let Some(epoch) = reserve_claim(region, player, core.issued_epoch(region), now, ttl) else {
        return revoked;
    };
    let lease = Lease {
        region,
        owner_uuid: player,
        epoch,
        expires_at: now.saturating_add(ttl),
        tick_budget_ms: 50,
        subscribers: Vec::new(),
    };
    if core.grant(host, lease) {
        let digest = host
            .state_hash(region)
            .map_or_else(|| "unavailable".to_string(), |hash| hex(&hash));
        tracing::info!(
            "radionoise: granted region ({}, {}) epoch {} expires_at {} digest {}",
            region.x,
            region.z,
            epoch,
            now.saturating_add(ttl),
            digest
        );
    } else {
        release_claim(region, player, epoch);
    }
    revoked
}

/// 把刚空出来的区域交给当前在那里的其他在线玩家：找到有 c0 连接且已收到清单的玩家，
/// 按当前位置同步租约并立刻发帧。对方换了区域时撤回的旧区域也进队列，处理轮数有上限。
async fn hand_over_regions(server: &Server, regions: &[RegionKey]) {
    let mut queue: Vec<RegionKey> = regions.to_vec();
    let mut handled = 0usize;
    while handled < 8 {
        let Some(region) = queue.pop() else {
            break;
        };
        handled += 1;
        let target = server.get_all_players().into_iter().find(|candidate| {
            let id = player_id(candidate);
            let position = candidate.get_position();
            if region_at(position.0, position.2) != region {
                return false;
            }
            CONNECTIONS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .any(|(pid, connection)| *pid == id && connection.manifest_received)
        });
        let Some(target) = target else {
            continue;
        };
        let id = player_id(&target);
        let position = target.get_position();
        let mut frames = Vec::new();
        let mut revoked = Vec::new();
        let granted;
        {
            let mut connections = CONNECTIONS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(index) = connections.iter().position(|(pid, _)| *pid == id) else {
                continue;
            };
            let mut sink = FrameSink {
                frames: Vec::new(),
                world: target.get_world(),
            };
            revoked = sync_leases(
                &mut connections[index].1.core,
                &mut sink,
                id,
                position,
                wall_clock_ms(),
                true,
            );
            granted = connections[index].1.core.active_lease(region).is_some();
            frames = sink.frames;
        }
        if granted {
            tracing::info!(
                "radionoise: handed region ({}, {}) to {}",
                region.x,
                region.z,
                target.get_name()
            );
        }
        if let Some(java) = target.as_java() {
            for frame in frames {
                java.send_custom_payload(CHANNEL.to_string(), frame).await;
            }
        }
        queue.extend(revoked);
    }
}

fn player_id(player: &Player) -> PlayerId {
    let id = player.get_id();
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&id.high.to_be_bytes());
    bytes[8..].copy_from_slice(&id.low.to_be_bytes());
    PlayerId(bytes)
}

/// 把核心的 `send` 收集成待发的帧。
struct FrameSink {
    frames: Vec<Vec<u8>>,
    world: World,
}

/// 状态流证据：权威收下检查点 tip、合并状态增量时各记一行。
fn log_state_flow(
    core: &AuthorityCore,
    player: &str,
    delta: Option<(RegionKey, Epoch, u64, u64, usize)>,
    tips: Option<(RegionKey, usize)>,
    resume: Option<(usize, Option<(RegionKey, Epoch, u64, u64)>)>,
) {
    if let Some((region, epoch, from_tick, to_tick, changes)) = delta {
        let merged = core
            .region_state(region)
            .filter(|state| state.epoch() == epoch && state.tick() == to_tick);
        match merged {
            Some(state) => tracing::info!(
                "radionoise: {} state delta for region ({}, {}) epoch {epoch} ticks {from_tick}..{to_tick} merged, delta {} chunks, table {} chunks",
                player,
                region.x,
                region.z,
                changes,
                state.chunks().count()
            ),
            None => tracing::debug!(
                "radionoise: {} state delta for region ({}, {}) epoch {epoch} ticks {from_tick}..{to_tick} not merged",
                player,
                region.x,
                region.z
            ),
        }
    }
    if let Some((region, count)) = tips {
        tracing::info!(
            "radionoise: {} checkpoint tips for region ({}, {}): {count}",
            player,
            region.x,
            region.z
        );
    }
    if let Some((count, first)) = resume {
        match first {
            Some((region, epoch, from_seq, to_seq)) => tracing::info!(
                "radionoise: {} resume request: {count} ranges, first region ({}, {}) epoch {epoch} seq {from_seq}..{to_seq}, authority accepted up to {}",
                player,
                region.x,
                region.z,
                core.resumed_seq(region, epoch).unwrap_or(0)
            ),
            None => tracing::info!("radionoise: {} resume request with no ranges", player),
        }
    }
}

impl Host for FrameSink {
    fn send(&mut self, _channel: Channel, corr_id: u32, message: Message) {
        match message.to_frame(corr_id).and_then(|frame| frame.encode()) {
            Ok(bytes) => self.frames.push(bytes),
            Err(error) => tracing::warn!("radionoise: encode frame failed: {error}"),
        }
    }

    fn now_ms(&mut self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64)
    }

    fn random(&mut self, out: &mut [u8]) {
        fill_random(out);
    }

    fn state_hash(&mut self, region: RegionKey) -> Option<[u8; 32]> {
        // 内核补丁在保留键上实时算摘要与已加载掩码；未打补丁的服务器上这两个键返回 None。
        // 区域没有全部加载时不给摘要，加载集合变化不算分歧。
        let side = REGION_CHUNKS as u32;
        let bits = side * side;
        let expected = if bits >= 64 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        };
        let mask_key = format!(
            "region_loaded_mask:{}:{}:{}",
            region.x, region.z, side
        );
        let mask_tree = self.world.get_custom_data(STATE_HASH_NAMESPACE, &mask_key)?;
        let mask_bytes: [u8; 8] = tree_bytes(&mask_tree)?.try_into().ok()?;
        if u64::from_le_bytes(mask_bytes) != expected {
            return None;
        }
        let key = format!("region_state_digest:{}:{}:{}", region.x, region.z, side);
        let tree = self.world.get_custom_data(STATE_HASH_NAMESPACE, &key)?;
        tree_bytes(&tree).and_then(|bytes| bytes.try_into().ok())
    }

    /// 缓存目录里已有且哈希对得上的对象直接给出，权威据此省掉一次对端往返。
    fn cache_read(&mut self, blob: BlobId) -> Vec<u8> {
        let Some(path) = blob_cache_path(blob) else {
            return Vec::new();
        };
        let Ok(data) = std::fs::read(&path) else {
            return Vec::new();
        };
        if radionoise_core::cache::sha256(&data) != blob.0 {
            let _ = std::fs::remove_file(&path);
            return Vec::new();
        }
        data
    }

    fn cache_load(&mut self) -> Vec<BlobId> {
        Vec::new()
    }

    fn cache_store(&mut self, _blob: BlobId, _data: &[u8]) {}

    fn cache_remove(&mut self, _blob: BlobId) {}
}

include!(concat!(env!("OUT_DIR"), "/demo_pack.rs"));

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// 按默认保留策略回收检查点图里的旧检查点与 tree：每个区域留最新 tip 与它的祖先。
/// 缓存里的对象留到下次加载按 refs 回收。
fn prune_checkpoints(core: &mut AuthorityCore, player: &str) {
    let pruned = core.retain_checkpoints(&RetentionPolicy::default());
    if !pruned.checkpoints.is_empty() || !pruned.trees.is_empty() {
        tracing::info!(
            "radionoise: {player} pruned {} checkpoints and {} trees from the checkpoint graph",
            pruned.checkpoints.len(),
            pruned.trees.len()
        );
    }
}

fn parse_hex32(name: &str) -> Option<[u8; 32]> {
    if name.len() != 64 || !name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&name[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn data_folder() -> Option<std::path::PathBuf> {
    let folder = DATA_FOLDER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if folder.is_empty() {
        return None;
    }
    Some(std::path::PathBuf::from(folder))
}

/// 插件数据目录里的 blob 缓存目录。
fn blob_cache_dir() -> Option<std::path::PathBuf> {
    Some(data_folder()?.join("blobs"))
}

/// 内容寻址 blob 在插件数据目录里的路径。
fn blob_cache_path(id: BlobId) -> Option<std::path::PathBuf> {
    Some(blob_cache_dir()?.join(hex(&id.0)))
}

/// 每个玩家的缓存引用文件目录：记下他的权威检查点 tip 引用的 blob，缓存回收据此保留对象。
fn refs_dir() -> Option<std::path::PathBuf> {
    Some(data_folder()?.join("refs"))
}

/// 缓存容量上限（字节）。数据目录里的 `cache-budget` 写一个十进制整数可改掉默认值。
fn cache_budget_bytes() -> u64 {
    let Some(folder) = data_folder() else {
        return DEFAULT_CACHE_BUDGET_BYTES;
    };
    let Ok(text) = std::fs::read_to_string(folder.join("cache-budget")) else {
        return DEFAULT_CACHE_BUDGET_BYTES;
    };
    text.trim()
        .parse::<u64>()
        .ok()
        .filter(|budget| *budget > 0)
        .unwrap_or(DEFAULT_CACHE_BUDGET_BYTES)
}

fn refs_bytes(core: &AuthorityCore) -> Vec<u8> {
    serde_json::to_vec(&core.referenced_content()).unwrap_or_default()
}

/// 写一个玩家的引用文件；写失败只记警告，下次保存再试。
fn write_refs(id: PlayerId, bytes: &[u8]) {
    let Some(folder) = refs_dir() else {
        return;
    };
    let path = folder.join(hex(&id.0));
    let temp = path.with_extension("tmp");
    let result = std::fs::create_dir_all(&folder)
        .and_then(|_| std::fs::write(&temp, bytes))
        .and_then(|_| std::fs::rename(&temp, &path));
    if let Err(error) = result {
        tracing::warn!("radionoise: cannot write cache refs {}: {error}", hex(&id.0));
    }
}

/// 所有玩家引用文件的并集：id 加上按缓存里的 tree 展开出的区块快照。没有任何可用
/// 引用文件时返回 `None`，调用方据此跳过回收与淘汰。
fn referenced_blob_ids() -> Option<HashSet<[u8; 32]>> {
    let refs = refs_dir()?;
    let entries = std::fs::read_dir(&refs).ok()?;
    let mut referenced: HashSet<[u8; 32]> = HashSet::new();
    let mut used_files = 0usize;
    for entry in entries.flatten() {
        let Ok(bytes) = std::fs::read(entry.path()) else {
            continue;
        };
        let Ok(ids) = serde_json::from_slice::<Vec<BlobId>>(&bytes) else {
            continue;
        };
        for id in ids {
            referenced.insert(id.0);
            let Some(path) = blob_cache_path(id) else {
                continue;
            };
            let Ok(data) = std::fs::read(&path) else {
                continue;
            };
            if let Ok(tree) = Tree::from_bytes(&data)
                && tree.id().ok() == Some(id)
            {
                for chunk in tree.chunks {
                    referenced.insert(chunk.blob.0);
                }
            }
        }
        used_files += 1;
    }
    (used_files > 0).then_some(referenced)
}

/// 按所有玩家引用文件的并集，删掉缓存里没有引用的 blob；没有任何可用引用文件时不回收。
fn collect_unreferenced_blobs() -> usize {
    let Some(referenced) = referenced_blob_ids() else {
        return 0;
    };
    let Some(blobs) = blob_cache_dir() else {
        return 0;
    };
    let Ok(entries) = std::fs::read_dir(&blobs) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some(id) = parse_hex32(name) else {
            continue;
        };
        if referenced.contains(&id) {
            continue;
        }
        if std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// 把 blob 缓存压回预算内。只淘汰没有被任何玩家引用的对象，从最旧的开始；被引用的内容
/// 即使超过预算也保留，并记一条警告。没有可用的引用文件时不动缓存。
fn enforce_cache_budget() {
    let Some(referenced) = referenced_blob_ids() else {
        return;
    };
    let Some(blobs) = blob_cache_dir() else {
        return;
    };
    let budget = cache_budget_bytes();
    let Ok(entries) = std::fs::read_dir(&blobs) else {
        return;
    };
    let mut stats: Vec<(BlobId, u64, u64)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some(id) = parse_hex32(name) else {
            continue;
        };
        let Ok(metadata) = std::fs::metadata(&path) else {
            continue;
        };
        let modified = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |elapsed| elapsed.as_millis() as u64);
        stats.push((BlobId(id), metadata.len(), modified));
    }
    let total: u64 = stats.iter().map(|(_, bytes, _)| *bytes).sum();
    if total <= budget {
        return;
    }
    let referenced: HashSet<BlobId> = referenced.into_iter().map(BlobId).collect();
    let pinned: u64 = stats
        .iter()
        .filter(|(id, _, _)| referenced.contains(id))
        .map(|(_, bytes, _)| *bytes)
        .sum();
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64);
    let plan = radionoise_core::cache::eviction_plan(
        &stats,
        &referenced,
        budget,
        now_ms,
        CACHE_EVICT_GRACE_MS,
    );
    let mut removed = 0usize;
    let mut removed_bytes = 0u64;
    for id in &plan {
        let Some(path) = blob_cache_path(*id) else {
            continue;
        };
        if std::fs::remove_file(&path).is_ok() {
            removed += 1;
            removed_bytes += stats
                .iter()
                .find(|(entry, _, _)| entry == id)
                .map_or(0, |(_, bytes, _)| *bytes);
        }
    }
    let remaining = total.saturating_sub(removed_bytes);
    if removed > 0 {
        tracing::info!(
            "radionoise: evicted {removed} unreferenced cached blobs ({removed_bytes} bytes), cache {remaining}/{budget} bytes"
        );
    }
    if remaining > budget {
        tracing::warn!(
            "radionoise: blob cache over budget: {remaining} bytes used, {budget} budget, {pinned} bytes referenced and kept"
        );
    }
}

/// 删掉 blob 缓存里文件名与内容哈希不符的文件；返回删除个数。`.tmp` 等其它文件不动。
fn prune_corrupt_blob_cache() -> usize {
    let Some(folder) = blob_cache_dir() else {
        return 0;
    };
    let Ok(entries) = std::fs::read_dir(&folder) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if name.len() != 64 || !name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        let Ok(data) = std::fs::read(&path) else {
            continue;
        };
        let actual = hex(&radionoise_core::cache::sha256(&data));
        if name.eq_ignore_ascii_case(&actual) {
            continue;
        }
        if std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// 把入库的 blob 写进插件数据目录；写失败只记警告，下次启动仍从对端补拉。
fn persist_blob(id: BlobId, data: &[u8]) {
    let Some(path) = blob_cache_path(id) else {
        return;
    };
    let Some(directory) = path.parent() else {
        return;
    };
    let temp = path.with_extension("tmp");
    let result = std::fs::create_dir_all(directory)
        .and_then(|_| std::fs::write(&temp, data))
        .and_then(|_| std::fs::rename(&temp, &path));
    if let Err(error) = result {
        tracing::warn!("radionoise: cannot cache blob {}: {error}", hex(&id.0));
    }
}

/// 按已知缺失清单从插件数据目录载入 blob，直到没有新的 blob 可载入；返回载入个数。
fn load_cached_blobs(core: &mut AuthorityCore) -> usize {
    let mut total = 0;
    loop {
        let wanted = core.missing_content();
        let mut loaded = 0;
        for id in wanted {
            if core.stored_blob(id).is_some() {
                continue;
            }
            let Some(path) = blob_cache_path(id) else {
                break;
            };
            let Ok(data) = std::fs::read(&path) else {
                continue;
            };
            if core.store_blob(id, data) {
                // tree 字节只有并入检查点图，tip 引用的区块快照才算得出来。
                core.ingest_stored(id);
                loaded += 1;
            } else {
                tracing::warn!(
                    "radionoise: dropping corrupt cached blob {}",
                    hex(&id.0)
                );
                let _ = std::fs::remove_file(&path);
            }
        }
        if loaded == 0 {
            break;
        }
        total += loaded;
    }
    total
}

fn authority_config(player: PlayerId, expected_longterm: Option<[u8; 32]>) -> AuthorityConfig {
    let mut blobs = Vec::new();
    let mut data = Vec::new();
    let mut files = Vec::new();
    for (path, bytes) in DEMO_PACK_FILES {
        let hash = radionoise_core::cache::sha256(bytes);
        let blob = BlobId(hash);
        data.push(BlobEntry {
            blob,
            size: bytes.len() as u32,
            hash,
            sig: Signature([0; 64]),
        });
        blobs.push((blob, bytes.to_vec()));
        files.push(serde_json::json!({
            "path": path,
            "blob": hex(&hash),
        }));
    }
    let index = serde_json::json!({
        "format": 1,
        "files": files,
    });
    let index_data = serde_json::to_vec(&index).expect("encode demo pack index");
    let index_hash = radionoise_core::cache::sha256(&index_data);
    let index_blob = BlobId(index_hash);
    let index_entry = BlobEntry {
        blob: index_blob,
        size: index_data.len() as u32,
        hash: index_hash,
        sig: Signature([0; 64]),
    };
    blobs.push((index_blob, index_data));

    AuthorityConfig {
        world_format_version: WORLD_FORMAT_VERSION,
        server_caps: CapabilityBitmap::HOST
            .union(CapabilityBitmap::RELAY)
            .union(CapabilityBitmap::BATCH)
            .union(CapabilityBitmap::COMPRESS)
            .union(CapabilityBitmap::CHUNK)
            .union(CapabilityBitmap::PATCH),
        ticket_caps: CapabilityBitmap::HOST
            .union(CapabilityBitmap::SEED)
            .union(CapabilityBitmap::BATCH)
            .union(CapabilityBitmap::COMPRESS)
            .union(CapabilityBitmap::CHUNK)
            .union(CapabilityBitmap::PATCH),
        tick_rate: 20,
        pinned_score_rule: [0; 32],
        room_id: RoomId(ROOM_ID),
        ticket_seed: Some(authority_seed()),
        expected_longterm,
        player,
        manifest: ManifestResp {
            logic: Vec::new(),
            assets: vec![index_entry],
            data,
            removed: Vec::new(),
            sig: Signature([0; 64]),
        },
        leases: Vec::new(),
        subscribe_only: Vec::new(),
        tick_budget_ms: 50,
        lease_ttl_ms: LEASE_TTL_MS,
        blobs,
    }
}

struct PayloadHandler;

impl EventHandler<PlayerCustomPayloadEvent> for PayloadHandler {
    async fn handle(&self, server: Server, event: EventRef<'_, PlayerCustomPayloadEvent>) {
        let Ok(payload) = event.get() else {
            return;
        };
        let PlayerCustomPayloadEvent {
            player,
            channel,
            data,
        } = payload;
        if channel != CHANNEL && channel != CHANNEL_COMPRESSED {
            return;
        }
        let Some(java) = player.as_java() else {
            tracing::warn!("radionoise: {} is not a Java player", player.get_name());
            return;
        };
        let id = player_id(&player);
        let position = player.get_position();
        let now = wall_clock_ms();
        let compressed_channel = channel == CHANNEL_COMPRESSED;
        let mut outbound: Vec<(String, Vec<u8>)> = Vec::new();
        let mut snapshot_to_write: Option<Vec<u8>> = None;
        let mut refs_to_write: Option<Vec<u8>> = None;
        let mut identity_to_write: Option<[u8; 32]> = None;
        // 没有活动连接也没有内存里的休眠会话时，看看进程重启前的快照。
        let has_connection = CONNECTIONS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|(pid, _)| *pid == id);
        let has_dormant = DORMANT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|(pid, _)| *pid == id);
        let mut stored_snapshot = if has_connection || has_dormant {
            None
        } else {
            player
                .get_custom_data(SESSION_DATA_NAMESPACE, SESSION_DATA_KEY)
                .await
                .and_then(|tree| tree_bytes(&tree))
        };
        let mut stored_missing = if has_connection || has_dormant {
            None
        } else {
            player
                .get_custom_data(SESSION_DATA_NAMESPACE, MISSING_DATA_KEY)
                .await
                .and_then(|tree| tree_bytes(&tree))
                .and_then(|bytes| serde_json::from_slice::<KnownMissing>(&bytes).ok())
        };
        // 玩家已经固定过的长期身份公钥；换钥的绑定会被权威拒绝。
        let stored_identity = if has_connection || has_dormant {
            None
        } else {
            player
                .get_custom_data(SESSION_DATA_NAMESPACE, IDENTITY_DATA_KEY)
                .await
                .and_then(|tree| tree_bytes(&tree))
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        };
        let mut blobs_to_persist: Vec<(BlobId, Vec<u8>)> = Vec::new();
        if !has_connection && !has_dormant {
            let stored_claims = player
                .get_custom_data(SESSION_DATA_NAMESPACE, REGION_CLAIMS_KEY)
                .await
                .and_then(|tree| tree_bytes(&tree));
            if let Some(bytes) = stored_claims {
                match RegionClaims::from_bytes(&bytes) {
                    Some(table) => {
                        let count = table.len();
                        claims().merge(&table, now);
                        tracing::info!("radionoise: merged {count} region claims from player data");
                    }
                    None => tracing::warn!("radionoise: unusable region claims in player data"),
                }
            }
        }
        let mut revoked_regions: Vec<RegionKey> = Vec::new();
        {
            let mut connections = CONNECTIONS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let decoded;
            let input: &[u8] = if compressed_channel {
                let Some(index) = connections.iter().position(|(pid, _)| *pid == id) else {
                    tracing::warn!(
                        "radionoise: {} sent a compressed payload before opening c0",
                        player.get_name()
                    );
                    return;
                };
                let connection = &mut connections[index].1;
                if !connection
                    .core
                    .client_caps()
                    .contains(CapabilityBitmap::COMPRESS)
                {
                    tracing::warn!(
                        "radionoise: {} sent a compressed payload without the capability",
                        player.get_name()
                    );
                    return;
                }
                match connection.decompressor.decompress(&data) {
                    Ok(bytes) => {
                        decoded = bytes;
                        decoded.as_slice()
                    }
                    Err(error) => {
                        tracing::warn!(
                            "radionoise: bad compressed payload from {}: {error}",
                            player.get_name()
                        );
                        return;
                    }
                }
            } else {
                &data
            };
            let Ok(messages) = radionoise_core::framing::decode_frames(input) else {
                tracing::warn!("radionoise: bad payload from {}", player.get_name());
                return;
            };
            let mut frames = Vec::new();
            let mut batching = false;
            for (corr_id, message) in messages {
                let is_manifest = matches!(&message, Message::ManifestReq(_));
                let is_prefetch = matches!(&message, Message::ManifestPrefetchReq(_));
                let is_asset_report = matches!(&message, Message::AssetReport(_));
                let incoming_blob = match &message {
                    Message::BlobChunk(chunk) => Some(chunk.blob),
                    _ => None,
                };
                if is_prefetch {
                    tracing::debug!(
                        "radionoise: {} requested a manifest prefetch",
                        player.get_name()
                    );
                }
                if let Message::AssetReport(report) = &message {
                    tracing::info!(
                        "radionoise: {} asset report: applied={}, assets={}, detail={:?}",
                        player.get_name(),
                        report.applied,
                        report.assets.len(),
                        report.detail
                    );
                }
                let digest_info = match &message {
                    Message::TickDigest(digest) => {
                        Some((digest.region, digest.epoch, digest.tick, digest.state_hash))
                    }
                    _ => None,
                };
                let delta_info = match &message {
                    Message::StateDelta(delta) => Some((
                        delta.region,
                        delta.epoch,
                        delta.from_tick,
                        delta.to_tick,
                        delta.changes.len(),
                    )),
                    _ => None,
                };
                let tips_info = match &message {
                    Message::CheckpointTips(tips) => Some((tips.region, tips.tips.len())),
                    _ => None,
                };
                let resume_info = match &message {
                    Message::ResumeBegin(begin) => Some((
                        begin.wal_summary.len(),
                        begin.wal_summary.first().map(|range| {
                            (
                                range.region,
                                range.epoch,
                                range.from_seq,
                                range.to_seq,
                            )
                        }),
                    )),
                    _ => None,
                };
                let mut sink = FrameSink {
                    frames: Vec::new(),
                    world: player.get_world(),
                };
                if matches!(&message, Message::PeerEndpoint(_))
                    && !connections.iter().any(|(pid, _)| *pid == id)
                {
                    tracing::debug!(
                        "radionoise: {} sent PEER_ENDPOINT before opening c0",
                        player.get_name()
                    );
                    continue;
                }
                let supported;
                if let Some(index) = connections.iter().position(|(pid, _)| *pid == id) {
                    let was_divergent = digest_info.is_some_and(|(region, _, _, _)| {
                        connections[index].1.core.has_divergence(region)
                    });
                    if let Message::PeerEndpoint(announce) = &message {
                        handle_peer_endpoint(
                            &connections[index].1.core,
                            id,
                            &player.get_name(),
                            corr_id,
                            announce,
                            &mut sink,
                            now as u64,
                        );
                        if connections[index].1.manifest_received {
                            // 没有租约的加入方只靠周期性的 PEER_ENDPOINT 出声；顺带按当前位置同步一次租约。
                            revoked_regions.extend(sync_leases(
                                &mut connections[index].1.core,
                                &mut sink,
                                id,
                                position,
                                now,
                                true,
                            ));
                        }
                    } else {
                        let result = connections[index].1.core.handle(&mut sink, corr_id, message);
                        if let Err(error) = result {
                            tracing::warn!(
                                "radionoise: handle failed for {}: {error:?}",
                                player.get_name()
                            );
                            return;
                        }
                        if let Some((region, epoch, tick, client_hash)) = digest_info {
                            let now_divergent = connections[index].1.core.has_divergence(region);
                            let pending = connections[index]
                                .1
                                .core
                                .digest_mismatch_pending(region);
                            if now_divergent && !was_divergent {
                                let authority = sink
                                    .state_hash(region)
                                    .map_or_else(|| "unavailable".to_string(), |hash| hex(&hash));
                                tracing::warn!(
                                    "radionoise: {} digest mismatch for region ({}, {}) at tick {tick}: authority {authority} client {}",
                                    player.get_name(),
                                    region.x,
                                    region.z,
                                    hex(&client_hash)
                                );
                            } else if pending {
                                tracing::debug!(
                                    "radionoise: {} digest differs once for region ({}, {}) at tick {tick}, waiting for the next report",
                                    player.get_name(),
                                    region.x,
                                    region.z
                                );
                            } else if !now_divergent {
                                if was_divergent {
                                    tracing::info!(
                                        "radionoise: {} digest matches again for region ({}, {}) at tick {tick}",
                                        player.get_name(),
                                        region.x,
                                        region.z
                                    );
                                } else if !connections[index]
                                    .1
                                    .digest_matched
                                    .contains(&(region, epoch))
                                {
                                    tracing::info!(
                                        "radionoise: {} digest matches for region ({}, {}) epoch {epoch} at tick {tick}",
                                        player.get_name(),
                                        region.x,
                                        region.z
                                    );
                                }
                                let matched = (region, epoch);
                                if !connections[index].1.digest_matched.contains(&matched) {
                                    connections[index].1.digest_matched.push(matched);
                                }
                                tracing::debug!(
                                    "radionoise: {} digest accepted for region ({}, {}) at tick {tick}",
                                    player.get_name(),
                                    region.x,
                                    region.z
                                );
                            }
                        }
                        log_state_flow(
                            &connections[index].1.core,
                            &player.get_name(),
                            delta_info,
                            tips_info,
                            resume_info,
                        );
                        if is_asset_report && !connections[index].1.pending_missing.is_empty() {
                            let pending = connections[index].1.pending_missing.clone();
                            let requested =
                                connections[index].1.core.request_blobs(&mut sink, &pending);
                            if requested > 0 {
                                tracing::info!(
                                    "radionoise: {} requested {} of {} known-missing blobs after reconnect",
                                    player.get_name(),
                                    requested,
                                    pending.len()
                                );
                            }
                            let kept: Vec<BlobId> = {
                                let core = &connections[index].1.core;
                                pending
                                    .into_iter()
                                    .filter(|blob| core.stored_blob(*blob).is_none())
                                    .collect()
                            };
                            let missing = missing_content_count(&connections[index].1.core);
                            connections[index].1.pending_missing = kept;
                            connections[index].1.watching_missing = true;
                            connections[index].1.missing_count = missing;
                        }
                        if connections[index].1.watching_missing {
                            let remaining = missing_content_count(&connections[index].1.core);
                            if remaining == 0 {
                                connections[index].1.watching_missing = false;
                                tracing::info!(
                                    "radionoise: {} refilled the known-missing content",
                                    player.get_name()
                                );
                            } else if remaining != connections[index].1.missing_count {
                                tracing::debug!(
                                    "radionoise: {} missing content now {remaining} blobs",
                                    player.get_name()
                                );
                            }
                            connections[index].1.missing_count = remaining;
                        }
                        if is_manifest {
                            connections[index].1.manifest_received = true;
                        }
                        if connections[index].1.manifest_received {
                            revoked_regions.extend(sync_leases(
                                &mut connections[index].1.core,
                                &mut sink,
                                id,
                                position,
                                now,
                                !is_manifest,
                            ));
                        }
                    }
                    if !connections[index].1.longterm_logged
                        && let Some(pubkey) =
                            connections[index].1.core.player_longterm_pubkey()
                    {
                        connections[index].1.longterm_logged = true;
                        identity_to_write = Some(pubkey);
                        remember_identity(id, pubkey, &player.get_name());
                        tracing::info!(
                            "radionoise: {} bound long-term identity {}",
                            player.get_name(),
                            hex(&pubkey)
                        );
                    }
                    let rejected_identity = connections[index].1.core.rejected_identity_count();
                    if rejected_identity != connections[index].1.identity_rejections {
                        let attempts =
                            rejected_identity - connections[index].1.identity_rejections;
                        connections[index].1.identity_rejections = rejected_identity;
                        tracing::warn!(
                            "radionoise: {} presented {attempts} long-term identities that do not match the stored key",
                            player.get_name()
                        );
                    }
                    let rejected = connections[index].1.core.rejected_checkpoint_count();
                    if rejected != connections[index].1.rejected_checkpoints {
                        let dropped = rejected - connections[index].1.rejected_checkpoints;
                        connections[index].1.rejected_checkpoints = rejected;
                        tracing::warn!(
                            "radionoise: {} dropped {dropped} checkpoints with invalid signatures",
                            player.get_name()
                        );
                    }
                    supported = connections[index].1.core.client_caps();
                    refresh_peer_directory(&connections[index].1.core, id, now as u64);
                } else {
                    let (resumed, mut core, persisted) = match take_dormant(id) {
                        Some(core) => {
                            tracing::info!(
                                "radionoise: {} reconnecting with a kept session",
                                player.get_name()
                            );
                            let persisted = core.snapshot();
                            (true, core, persisted)
                        }
                        None => match stored_snapshot.take() {
                            Some(bytes) => {
                                match AuthorityCore::restore(
                                    authority_config(id, stored_identity),
                                    &bytes,
                                ) {
                                    Ok(mut core) => {
                                        let cached = load_cached_blobs(&mut core);
                                        tracing::info!(
                                            "radionoise: {} restored the authority session snapshot ({} bytes, {} checkpoint tips, {cached} cached blobs)",
                                            player.get_name(),
                                            bytes.len(),
                                            core.checkpoints().tips().len()
                                        );
                                        (false, core, bytes)
                                    }
                                    Err(error) => {
                                        tracing::warn!(
                                            "radionoise: {} has an unusable authority session snapshot: {error:?}",
                                            player.get_name()
                                        );
                                        let core =
                                            AuthorityCore::new(authority_config(id, stored_identity));
                                        let persisted = core.snapshot();
                                        (false, core, persisted)
                                    }
                                }
                            }
                            None => {
                                let core =
                                    AuthorityCore::new(authority_config(id, stored_identity));
                                let persisted = core.snapshot();
                                (false, core, persisted)
                            }
                        },
                    };
                    if let Err(error) = core.handle(&mut sink, corr_id, message) {
                        tracing::warn!(
                            "radionoise: handle failed for {}: {error:?}",
                            player.get_name()
                        );
                        return;
                    }
                    log_state_flow(&core, &player.get_name(), delta_info, tips_info, resume_info);
                    let manifest_received = is_manifest;
                    if manifest_received {
                        sync_leases(&mut core, &mut sink, id, position, now, false);
                    }
                    supported = core.client_caps();
                    tracing::info!(
                        "radionoise: {} {} c0 (batch={}, compress={})",
                        player.get_name(),
                        if resumed { "resumed" } else { "opened" },
                        supported.contains(CapabilityBitmap::BATCH),
                        supported.contains(CapabilityBitmap::COMPRESS)
                    );
                    let mut connection = PeerConnection::new(core, persisted, manifest_received);
                    if let Some(report) = stored_missing.take() {
                        let blobs = missing_blobs(&report);
                        let regions = report.regions.iter().filter(|r| !r.blobs.is_empty()).count();
                        tracing::info!(
                            "radionoise: {} restored the known-missing list: {regions} regions missing blobs, {} blobs, {} pulls",
                            player.get_name(),
                            blobs.len(),
                            report.pulls.len()
                        );
                        connection.missing_count = blobs.len();
                        connection.watching_missing = connection.missing_count > 0;
                        connection.pending_missing = blobs;
                    }
                    // 快照不带 blob 字节，恢复后按 tip 引用的对象看缺多少。
                    let derived = missing_content_count(&connection.core);
                    if derived > 0 {
                        tracing::info!(
                            "radionoise: {} restored with {derived} blobs missing from checkpoint tips",
                            player.get_name()
                        );
                        connection.watching_missing = true;
                        connection.missing_count = derived;
                    }
                    refs_to_write = Some(refs_bytes(&connection.core));
                    connections.push((id, connection));
                }
                if let Some(blob) = incoming_blob
                    && let Some((_, connection)) = connections.iter().find(|(pid, _)| *pid == id)
                    && let Some(data) = connection.core.stored_blob(blob)
                {
                    blobs_to_persist.push((blob, data.to_vec()));
                }
                frames.extend(sink.frames);
                batching |= supported.contains(CapabilityBitmap::BATCH);
            }
            if let Some(index) = connections.iter().position(|(pid, _)| *pid == id) {
                let snapshot = connections[index].1.core.snapshot();
                if snapshot != connections[index].1.persisted {
                    connections[index].1.persisted = snapshot.clone();
                    snapshot_to_write = Some(snapshot);
                    refs_to_write = Some(refs_bytes(&connections[index].1.core));
                }
            }
            if !frames.is_empty() {
                let payloads = if batching {
                    radionoise_core::framing::pack_frames(&frames, MAX_PAYLOAD_BYTES)
                } else {
                    frames
                };
                let Some(index) = connections.iter().position(|(pid, _)| *pid == id) else {
                    return;
                };
                let connection = &mut connections[index].1;
                let compress = connection
                    .core
                    .client_caps()
                    .contains(CapabilityBitmap::COMPRESS);
                for bytes in payloads {
                    if compress && bytes.len() >= MIN_COMPRESS_BYTES {
                        match connection.compressor.compress(&bytes) {
                            Ok(body) => outbound.push((CHANNEL_COMPRESSED.to_string(), body)),
                            Err(error) => {
                                tracing::warn!(
                                    "radionoise: compress failed for {}: {error}",
                                    player.get_name()
                                );
                                return;
                            }
                        }
                    } else {
                        outbound.push((CHANNEL.to_string(), bytes));
                    }
                }
            }
        }
        hand_over_regions(&server, &revoked_regions).await;
        for (blob, data) in &blobs_to_persist {
            persist_blob(*blob, data);
        }
        if !blobs_to_persist.is_empty() {
            enforce_cache_budget();
        }
        if let Some(snapshot) = snapshot_to_write {
            player
                .set_custom_data(
                    SESSION_DATA_NAMESPACE,
                    SESSION_DATA_KEY,
                    &snapshot_tree(&snapshot),
                )
                .await;
        }
        if let Some(pubkey) = identity_to_write {
            player
                .set_custom_data(
                    SESSION_DATA_NAMESPACE,
                    IDENTITY_DATA_KEY,
                    &snapshot_tree(&pubkey),
                )
                .await;
        }
        if let Some(refs) = refs_to_write {
            write_refs(id, &refs);
        }
        let claims_bytes = claims().to_bytes();
        let claims_changed = {
            let mut last = last_claims();
            if *last == claims_bytes {
                false
            } else {
                *last = claims_bytes.clone();
                true
            }
        };
        if claims_changed {
            player
                .set_custom_data(
                    SESSION_DATA_NAMESPACE,
                    REGION_CLAIMS_KEY,
                    &snapshot_tree(&claims_bytes),
                )
                .await;
        }
        for (channel, bytes) in outbound {
            java.send_custom_payload(channel, bytes).await;
        }
    }
}

struct LeaveHandler;

impl EventHandler<PlayerLeaveEvent> for LeaveHandler {
    async fn handle(&self, server: Server, event: EventRef<'_, PlayerLeaveEvent>) {
        let Ok(leave) = event.get() else {
            return;
        };
        let id = player_id(&leave.player);
        peer_directory().remove(id);
        let mut cores = Vec::new();
        {
            let mut connections = CONNECTIONS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut index = 0;
            while index < connections.len() {
                if connections[index].0 == id {
                    let (_, connection) = connections.remove(index);
                    cores.push(connection.core);
                } else {
                    index += 1;
                }
            }
        }
        for core in &mut cores {
            prune_checkpoints(core, &leave.player.get_name());
        }
        // 离开的玩家占着区域、同区域还有在线玩家时马上交出归属，不等租约到期。
        let others: Vec<Player> = server.get_all_players();
        let mut released: Vec<RegionKey> = Vec::new();
        for core in &mut cores {
            for lease in core.active_leases() {
                let present = others.iter().any(|candidate| {
                    if player_id(candidate) == id {
                        return false;
                    }
                    let position = candidate.get_position();
                    region_at(position.0, position.2) == lease.region
                });
                if present && core.release_lease(lease.region).is_some() {
                    release_claim(lease.region, id, lease.epoch);
                    released.push(lease.region);
                    tracing::info!(
                        "radionoise: {} left region ({}, {}) epoch {} to a nearby player",
                        leave.player.get_name(),
                        lease.region.x,
                        lease.region.z,
                        lease.epoch
                    );
                }
            }
        }
        for core in &cores {
            for lease in core.active_leases() {
                tracing::info!(
                    "radionoise: {} left with lease region ({}, {}) epoch {} expires_at {}",
                    leave.player.get_name(),
                    lease.region.x,
                    lease.region.z,
                    lease.epoch,
                    lease.expires_at
                );
            }
        }
        // 离开时把当前会话快照、已知缺失清单与归属表写进玩家数据；进程重启后靠它们恢复。
        if let Some(bytes) = cores.first().map(AuthorityCore::snapshot) {
            leave
                .player
                .set_custom_data(
                    SESSION_DATA_NAMESPACE,
                    SESSION_DATA_KEY,
                    &snapshot_tree(&bytes),
                )
                .await;
        }
        if let Some(core) = cores.first() {
            let report = core.known_missing();
            let regions = report
                .regions
                .iter()
                .filter(|region| !region.blobs.is_empty())
                .count();
            let blobs: usize = report
                .regions
                .iter()
                .map(|region| region.blobs.len())
                .sum();
            let empty = report
                .regions
                .iter()
                .filter(|region| region.merged_tick.is_none())
                .count();
            if let Ok(bytes) = serde_json::to_vec(&report) {
                leave
                    .player
                    .set_custom_data(
                        SESSION_DATA_NAMESPACE,
                        MISSING_DATA_KEY,
                        &snapshot_tree(&bytes),
                    )
                    .await;
            }
            write_refs(id, &refs_bytes(core));
            if blobs == 0 && report.pulls.is_empty() && empty == 0 {
                tracing::debug!(
                    "radionoise: {} left with no known missing content",
                    leave.player.get_name()
                );
            } else {
                tracing::info!(
                    "radionoise: {} left with known missing content: {regions} regions missing blobs ({blobs} blobs), {empty} regions without a merged table, {} pulls",
                    leave.player.get_name(),
                    report.pulls.len()
                );
            }
        }
        enforce_cache_budget();
        let claims_bytes = claims().to_bytes();
        if !claims().is_empty() {
            leave
                .player
                .set_custom_data(
                    SESSION_DATA_NAMESPACE,
                    REGION_CLAIMS_KEY,
                    &snapshot_tree(&claims_bytes),
                )
                .await;
            *last_claims() = claims_bytes;
        }
        for core in cores {
            let mut dormant = DORMANT
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            dormant.retain(|(pid, _)| *pid != id);
            if dormant.len() >= MAX_DORMANT {
                dormant.remove(0);
            }
            dormant.push((id, core));
        }
        hand_over_regions(&server, &released).await;
    }
}

struct Radionoise;

impl Plugin for Radionoise {
    fn new() -> Self {
        Self
    }

    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            name: "radionoise".into(),
            version: "0.1.0".into(),
            authors: vec!["KelaLeaf".into()],
            description: "RADIONOISE distributed layer".into(),
            dependencies: Vec::new(),
            permissions: vec!["fs.read.data".into(), "fs.write.data".into()],
        }
    }

    async fn on_load(&self, context: Context) -> Result<()> {
        *DATA_FOLDER
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = context.get_data_folder();
        load_identities();
        let removed = collect_unreferenced_blobs();
        if removed > 0 {
            tracing::info!("radionoise: removed {removed} unreferenced cached blobs");
        }
        enforce_cache_budget();
        let _ = context.register_event_handler::<PlayerCustomPayloadEvent, _>(
            PayloadHandler,
            EventPriority::Normal,
            false,
        );
        let _ = context.register_event_handler::<PlayerLeaveEvent, _>(
            LeaveHandler,
            EventPriority::Normal,
            false,
        );
        tracing::info!("radionoise plugin loaded (c0 channel {CHANNEL})");
        Ok(())
    }

    async fn on_unload(&self, context: Context) -> Result<()> {
        // 卸载时还在线的玩家先落盘快照与已知缺失清单；关服时玩家已经离开，走 LeaveHandler。
        let players = context.get_server().get_all_players();
        let claims_bytes = claims().to_bytes();
        let mut flushed = 0usize;
        for player in players {
            let id = player_id(&player);
            peer_directory().remove(id);
            let mut cores = Vec::new();
            {
                let mut connections = CONNECTIONS
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut index = 0;
                while index < connections.len() {
                    if connections[index].0 == id {
                        cores.push(connections.remove(index).1.core);
                    } else {
                        index += 1;
                    }
                }
            }
            let Some(core) = cores.first_mut() else {
                continue;
            };
            prune_checkpoints(core, &player.get_name());
            let bytes = core.snapshot();
            player
                .set_custom_data(
                    SESSION_DATA_NAMESPACE,
                    SESSION_DATA_KEY,
                    &snapshot_tree(&bytes),
                )
                .await;
            let report = core.known_missing();
            if let Ok(json) = serde_json::to_vec(&report) {
                player
                    .set_custom_data(
                        SESSION_DATA_NAMESPACE,
                        MISSING_DATA_KEY,
                        &snapshot_tree(&json),
                    )
                    .await;
            }
            if !claims_bytes.is_empty() {
                player
                    .set_custom_data(
                        SESSION_DATA_NAMESPACE,
                        REGION_CLAIMS_KEY,
                        &snapshot_tree(&claims_bytes),
                    )
                    .await;
            }
            write_refs(id, &refs_bytes(core));
            flushed += 1;
        }
        tracing::info!("radionoise: flushed {flushed} online sessions before unload");
        enforce_cache_budget();
        let removed = prune_corrupt_blob_cache();
        if removed > 0 {
            tracing::info!("radionoise: removed {removed} corrupt cached blobs");
        }
        Ok(())
    }
}

register_plugin!(Radionoise);
