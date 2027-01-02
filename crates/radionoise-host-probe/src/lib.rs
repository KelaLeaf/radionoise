//! 宿主空壳：用 wasmtime 实例化 radionoise-core 组件并读回 capabilities。
//!
//! 两个宿主（pumpkin 侧与客户端侧）共用这里的链接代码，能力值各自给。
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::io::Write;

use wasmtime::component::{Component, HasSelf, Linker, ResourceTable};
use wasmtime::{Engine, Store};
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

wasmtime::component::bindgen!({
    path: "../../wit",
    world: "core",
    imports: { default: async },
    exports: { default: async },
});

use radionoise::adapter::{
    kernel,
    region_tick,
    types::{KernelCaps, RegionHandle, RegionKey, RegionState, TickReport},
};
use radionoise_core::cache::sha256;
use radionoise_core::{AuthorityConfig, LogicConfig, Outgoing, PeerConfig};
use radionoise_wire::messages::{
    BlobEntry, BlobId, CapabilityBitmap, Channel, Grant, Lease, LocalMetrics, LogicEntry,
    ManifestResp, NatType, Platform, PlayerId, RegionKey as WireRegionKey, RoomId, Signature,
};

mod c1;
mod session;
pub use c1::C1Manager;
pub use session::{Role, Session};

/// 探针宿主给出的状态哈希。会话宿主在客户端内核接口接通前返回不可用。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateHashMode {
    Synthetic,
    Unavailable,
}

struct Host {
    caps: KernelCaps,
    wasi_ctx: WasiCtx,
    resource_table: ResourceTable,
    clock: u64,
    state_hash: StateHashMode,
    /// 客户端算出的区域摘要；有值时优先于 `state_hash` 的固定模式。
    state_hashes: HashMap<(i32, i32), [u8; 32]>,
    /// 客户端累计的摘要计数（方块变化、实体、流体 tick、方块 tick）。
    digest_counts: HashMap<(i32, i32), (u64, u64, u64, u64)>,
    /// 本机内容缓存的目录；没设置时缓存只在内存里。
    cache_dir: Option<PathBuf>,
    /// 本机 WAL 的目录；没设置时 WAL 只在核心里。
    wal_dir: Option<PathBuf>,
    /// 会话宿主用真实时间；探针与 loopback 用递增的假时钟。
    realtime: bool,
    /// 写进 blob 缓存的次数；会话用它决定何时检查缓存预算。
    cache_writes: u64,
}

impl Host {
    /// 客户端算出的区域摘要；核心通过 WIT 读取时优先用这个值。
    pub(crate) fn set_state_hash(&mut self, region_x: i32, region_z: i32, hash: [u8; 32]) {
        self.state_hashes.insert((region_x, region_z), hash);
    }

    /// 客户端累计的摘要计数。
    pub(crate) fn set_digest_counts(
        &mut self,
        region_x: i32,
        region_z: i32,
        counts: (u64, u64, u64, u64),
    ) {
        self.digest_counts.insert((region_x, region_z), counts);
    }

    pub(crate) fn clear_state_hash(&mut self, region_x: i32, region_z: i32) {
        self.state_hashes.remove(&(region_x, region_z));
    }
}

impl WasiView for Host {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi_ctx,
            table: &mut self.resource_table,
        }
    }
}

impl radionoise::adapter::types::Host for Host {}

impl radionoise::adapter::host::Host for Host {
    async fn now_ms(&mut self) -> u64 {
        if self.realtime {
            return std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_millis() as u64);
        }
        self.clock += 1;
        self.clock
    }

    async fn random(&mut self, len: u32) -> Vec<u8> {
        let mut out = vec![0u8; len as usize];
        if getrandom::fill(&mut out).is_err() {
            eprintln!("radionoise: random source failed, using a time seed");
            let mut state = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0x9E37_79B9_7F4A_7C15, |d| d.as_nanos() as u64)
                | 1;
            for byte in &mut out {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = (state >> 24) as u8;
            }
        }
        out
    }

    async fn digest_counts(&mut self, region_x: i32, region_z: i32) -> (u64, u64, u64, u64) {
        self.digest_counts
            .get(&(region_x, region_z))
            .copied()
            .unwrap_or((0, 0, 0, 0))
    }

    async fn state_hash(&mut self, region_x: i32, region_z: i32) -> Vec<u8> {
        if let Some(hash) = self.state_hashes.get(&(region_x, region_z)) {
            return hash.to_vec();
        }
        match self.state_hash {
            StateHashMode::Synthetic => {
                radionoise_wire::digest::digest_blocks([(region_x * 128, 64, region_z * 128, 1)])
                    .to_vec()
            }
            StateHashMode::Unavailable => Vec::new(),
        }
    }

    async fn cache_load(&mut self) -> Vec<Vec<u8>> {
        let Some(dir) = &self.cache_dir else {
            return Vec::new();
        };
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(id) = parse_hex_id(&name) else {
                continue;
            };
            let Ok(data) = std::fs::read(entry.path()) else {
                continue;
            };
            if radionoise_core::cache::sha256(&data) != id {
                eprintln!("radionoise: dropping corrupt cached blob {name}");
                let _ = std::fs::remove_file(entry.path());
                continue;
            }
            out.push(id.to_vec());
        }
        out
    }

    async fn cache_store(&mut self, blob_id: Vec<u8>, data: Vec<u8>) {
        let Ok(id) = <[u8; 32]>::try_from(blob_id.as_slice()) else {
            return;
        };
        // 写盘前再核对一次内容哈希；核心已经验过，这里防的是调用方绕过核心直接写。
        if radionoise_core::cache::sha256(&data) != id {
            eprintln!("radionoise: cache store rejected a blob with a wrong hash");
            return;
        }
        let Some(dir) = &self.cache_dir else {
            return;
        };
        if let Err(error) = store_blob(dir, &id, &data) {
            eprintln!("radionoise: cache store failed: {error}");
        }
        self.cache_writes = self.cache_writes.wrapping_add(1);
    }

    async fn cache_remove(&mut self, blob_id: Vec<u8>) {
        let Ok(id) = <[u8; 32]>::try_from(blob_id.as_slice()) else {
            return;
        };
        let Some(dir) = &self.cache_dir else {
            return;
        };
        let _ = std::fs::remove_file(dir.join(hex_id(&id)));
    }

    async fn cache_read(&mut self, blob_id: Vec<u8>) -> Vec<u8> {
        let Ok(id) = <[u8; 32]>::try_from(blob_id.as_slice()) else {
            return Vec::new();
        };
        let Some(dir) = &self.cache_dir else {
            return Vec::new();
        };
        let path = dir.join(hex_id(&id));
        let Ok(data) = std::fs::read(&path) else {
            return Vec::new();
        };
        if sha256(&data) != id {
            eprintln!("radionoise: dropping corrupt cached blob {}", hex_id(&id));
            let _ = std::fs::remove_file(path);
            return Vec::new();
        }
        data
    }

    async fn wal_load(&mut self) -> Vec<u8> {
        let Some(dir) = &self.wal_dir else {
            return Vec::new();
        };
        load_wal(dir)
    }

    async fn wal_append(&mut self, bytes: Vec<u8>) {
        let Some(dir) = &self.wal_dir else {
            return;
        };
        if let Err(error) = append_wal(dir, &bytes) {
            eprintln!("radionoise: wal append failed: {error}");
        }
    }

    async fn wal_flush(&mut self) {
        let Some(dir) = &self.wal_dir else {
            return;
        };
        if let Err(error) = flush_wal(dir) {
            eprintln!("radionoise: wal flush failed: {error}");
        }
    }

    async fn wal_rewrite(&mut self, bytes: Vec<u8>) {
        let Some(dir) = &self.wal_dir else {
            return;
        };
        if let Err(error) = rewrite_wal(dir, &bytes) {
            eprintln!("radionoise: wal rewrite failed: {error}");
        }
    }

    async fn chunk_has(&mut self, id: Vec<u8>) -> bool {
        let Ok(id) = <[u8; 32]>::try_from(id.as_slice()) else {
            return false;
        };
        let Some(dir) = chunk_dir(&self.cache_dir) else {
            return false;
        };
        dir.join(hex_id(&id)).is_file()
    }

    async fn chunk_load(&mut self, id: Vec<u8>) -> Vec<u8> {
        let Ok(id) = <[u8; 32]>::try_from(id.as_slice()) else {
            return Vec::new();
        };
        let Some(dir) = chunk_dir(&self.cache_dir) else {
            return Vec::new();
        };
        let path = dir.join(hex_id(&id));
        let Ok(data) = std::fs::read(&path) else {
            return Vec::new();
        };
        if sha256(&data) != id {
            eprintln!("radionoise: dropping corrupt chunk {}", hex_id(&id));
            let _ = std::fs::remove_file(path);
            return Vec::new();
        }
        data
    }

    async fn chunk_store(&mut self, id: Vec<u8>, data: Vec<u8>) {
        let Ok(id) = <[u8; 32]>::try_from(id.as_slice()) else {
            return;
        };
        if sha256(&data) != id {
            return;
        }
        let Some(dir) = chunk_dir(&self.cache_dir) else {
            return;
        };
        if let Err(error) = store_blob(&dir, &id, &data) {
            eprintln!("radionoise: chunk store failed: {error}");
        }
    }

    async fn chunk_prune(&mut self) {
        let Some(dir) = &self.cache_dir else {
            return;
        };
        match prune_chunks(dir) {
            Ok(removed) if removed > 0 => {
                eprintln!("radionoise: pruned {removed} unreferenced chunks");
            }
            Ok(_) => {}
            Err(error) => eprintln!("radionoise: chunk prune failed: {error}"),
        }
    }
}

impl kernel::Host for Host {
    async fn capabilities(&mut self) -> KernelCaps {
        self.caps.clone()
    }
}

impl region_tick::Host for Host {
    async fn claim_region(&mut self, _key: RegionKey) -> Result<RegionHandle, String> {
        Err("unsupported".to_string())
    }

    async fn release_region(&mut self, _handle: RegionHandle) -> Result<(), String> {
        Err("unsupported".to_string())
    }

    async fn set_region_state(
        &mut self,
        _handle: RegionHandle,
        _state: RegionState,
    ) -> Result<(), String> {
        Err("unsupported".to_string())
    }

    async fn tick_region_once(&mut self, _handle: RegionHandle) -> Result<TickReport, String> {
        Err("unsupported".to_string())
    }

    async fn tick_counter(&mut self) -> u64 {
        0
    }
}

pub fn caps(can_send_in_config_phase: bool) -> KernelCaps {
    KernelCaps {
        can_tick_region: true,
        can_freeze_region: true,
        has_loaded_but_inactive: true,
        gates_scheduled_ticks: true,
        can_send_in_config_phase,
        can_return_to_config_phase: can_send_in_config_phase,
        supports_known_packs: can_send_in_config_phase,
        supports_resource_pack_uuid: can_send_in_config_phase,
        can_hot_reload_logic: true,
        can_unload_logic: true,
        world_format_version: 26,
        max_tick_budget_ms: 50,
        tick_rate: 20,
    }
}

pub async fn probe(wasm: &str, caps: KernelCaps, label: &str) -> wasmtime::Result<()> {
    let engine = Engine::default();
    let component = Component::from_file(&engine, Path::new(wasm))?;
    let mut linker = Linker::new(&engine);
    wasmtime_wasi::p3::add_to_linker(&mut linker)?;
    Core::add_to_linker::<_, HasSelf<_>>(&mut linker, |state: &mut Host| state)?;

    let mut store = Store::new(
        &engine,
        Host {
            caps,
            wasi_ctx: WasiCtxBuilder::new().build(),
            resource_table: ResourceTable::new(),
            clock: 0,
            state_hash: StateHashMode::Synthetic,
            state_hashes: HashMap::new(),
            digest_counts: HashMap::new(),
            cache_dir: None,
            wal_dir: None,
            realtime: false,
            cache_writes: 0,
        },
    );
    let bindings = Core::instantiate_async(&mut store, &component, &linker).await?;
    let got = bindings
        .radionoise_adapter_lifecycle()
        .call_capabilities(&mut store)
        .await?;

    println!(
        "{label}: tick_region={} freeze={} loaded_inactive={} gates_scheduled={} \
         config_phase={} known_packs={} pack_uuid={} hot_reload={} unload={} \
         world_format={} max_budget_ms={} tick_rate={}",
        got.can_tick_region,
        got.can_freeze_region,
        got.has_loaded_but_inactive,
        got.gates_scheduled_ticks,
        got.can_send_in_config_phase,
        got.supports_known_packs,
        got.supports_resource_pack_uuid,
        got.can_hot_reload_logic,
        got.can_unload_logic,
        got.world_format_version,
        got.max_tick_budget_ms,
        got.tick_rate,
    );
    Ok(())
}

/// 同一份组件实例化两份（加入方 / 权威），用 postcard 帧在两者之间跑完握手闭环。
pub async fn loopback(wasm: &str) -> wasmtime::Result<()> {
    use std::collections::{BTreeMap, VecDeque};

    use radionoise_wire::messages::MessageType;

    let engine = Engine::default();
    let component = Component::from_file(&engine, Path::new(wasm))?;

    let authority = demo_authority_config();
    let peer = peer_config();

    let mut linker = Linker::new(&engine);
    wasmtime_wasi::p3::add_to_linker(&mut linker)?;
    Core::add_to_linker::<_, HasSelf<_>>(&mut linker, |state: &mut Host| state)?;

    let new_store = |caps: KernelCaps| {
        Store::new(
            &engine,
            Host {
                caps,
                wasi_ctx: WasiCtxBuilder::new().build(),
                resource_table: ResourceTable::new(),
                clock: 0,
                state_hash: StateHashMode::Synthetic,
                state_hashes: HashMap::new(),
                digest_counts: HashMap::new(),
                cache_dir: None,
                wal_dir: None,
                realtime: false,
                cache_writes: 0,
            },
        )
    };
    let mut peer_store = new_store(caps(true));
    let mut authority_store = new_store(caps(false));
    let peer_bindings = Core::instantiate_async(&mut peer_store, &component, &linker).await?;
    let authority_bindings =
        Core::instantiate_async(&mut authority_store, &component, &linker).await?;
    let peer_logic = peer_bindings.radionoise_adapter_logic();
    let authority_logic = authority_bindings.radionoise_adapter_logic();

    let peer_config = postcard::to_allocvec(&LogicConfig::Peer(peer)).expect("encode peer config");
    let authority_config =
        postcard::to_allocvec(&LogicConfig::Authority(authority)).expect("encode authority config");
    peer_logic
        .call_init(&mut peer_store, &peer_config)
        .await?
        .expect("peer init");
    authority_logic
        .call_init(&mut authority_store, &authority_config)
        .await?
        .expect("authority init");

    let mut counts: BTreeMap<u16, usize> = BTreeMap::new();
    let mut to_authority: VecDeque<Outgoing> = VecDeque::new();
    let mut to_peer: VecDeque<Outgoing> = VecDeque::new();
    let start = peer_logic
        .call_start(&mut peer_store)
        .await?
        .expect("peer start");
    for action in postcard::from_bytes::<Vec<Outgoing>>(&start).expect("decode actions") {
        *counts.entry(action.kind).or_default() += 1;
        assert_eq!(action.channel, Channel::Control.code());
        to_authority.push_back(action);
    }

    for _ in 0..1024 {
        if let Some(action) = to_authority.pop_front() {
            let out = authority_logic
                .call_handle(
                    &mut authority_store,
                    action.corr_id,
                    action.kind,
                    &action.payload,
                )
                .await?
                .expect("authority handle");
            for next in postcard::from_bytes::<Vec<Outgoing>>(&out).expect("decode actions") {
                *counts.entry(next.kind).or_default() += 1;
                assert_eq!(next.channel, Channel::Control.code());
                to_peer.push_back(next);
            }
            continue;
        }
        if let Some(action) = to_peer.pop_front() {
            let out = peer_logic
                .call_handle(&mut peer_store, action.corr_id, action.kind, &action.payload)
                .await?
                .expect("peer handle");
            for next in postcard::from_bytes::<Vec<Outgoing>>(&out).expect("decode actions") {
                *counts.entry(next.kind).or_default() += 1;
                assert_eq!(next.channel, Channel::Control.code());
                to_authority.push_back(next);
            }
            continue;
        }
        break;
    }

    for _ in 0..40 {
        let out = peer_logic
            .call_tick(&mut peer_store)
            .await?
            .expect("peer tick");
        for action in postcard::from_bytes::<Vec<Outgoing>>(&out).expect("decode actions") {
            *counts.entry(action.kind).or_default() += 1;
            assert_eq!(action.channel, Channel::Control.code());
            let out = authority_logic
                .call_handle(
                    &mut authority_store,
                    action.corr_id,
                    action.kind,
                    &action.payload,
                )
                .await?
                .expect("authority handle tick digest");
            assert!(
                postcard::from_bytes::<Vec<Outgoing>>(&out)
                    .expect("decode actions")
                    .is_empty()
            );
        }
    }

    let peer_state = peer_logic.call_status(&mut peer_store).await?;
    let authority_state = authority_logic.call_status(&mut authority_store).await?;
    let names: [(u16, &str); 9] = [
        (1, "HELLO"),
        (2, "HELLO_ACK"),
        (3, "MANIFEST_REQ"),
        (4, "MANIFEST_RESP"),
        (7, "GRANT"),
        (16, "CHUNK_INDEX_REQ"),
        (17, "CHUNK_INDEX"),
        (18, "CHUNK_REQ"),
        (19, "CHUNK_DATA"),
    ];
    for (code, name) in names {
        println!("{name}: {}", counts.get(&code).copied().unwrap_or(0));
    }
    println!(
        "TICK_DIGEST: {}",
        counts
            .get(&MessageType::TickDigest.code())
            .copied()
            .unwrap_or(0)
    );
    println!("peer_state={peer_state} authority_state={authority_state}");

    let missing: Vec<&str> = names
        .iter()
        .filter(|(code, _)| !counts.contains_key(code))
        .map(|(_, name)| *name)
        .collect();
    if !missing.is_empty()
        || peer_state != 5
        || authority_state != 1
        || counts.get(&MessageType::TickDigest.code()) != Some(&1)
    {
        wasmtime::bail!(
            "loopback incomplete: missing {missing:?}, peer={peer_state}, authority={authority_state}, digest={:?}",
            counts.get(&MessageType::TickDigest.code())
        );
    }
    Ok(())
}

/// 加入方配置：平台取宿主环境，其余为 P1 探针值。
pub fn peer_config() -> PeerConfig {
    let os = match std::env::consts::OS {
        "macos" => "osx",
        "windows" => "windows",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        other => other,
    };
    PeerConfig {
        world_format_version: 26,
        longterm_seed: None,
        expected_authority: None,
        platform: Platform {
            os: os.into(),
            arch: arch.into(),
        },
        caps: CapabilityBitmap::HOST
            .union(CapabilityBitmap::SEED)
            .union(CapabilityBitmap::BATCH)
            .union(CapabilityBitmap::COMPRESS)
            .union(CapabilityBitmap::CHUNK)
            .union(CapabilityBitmap::PATCH),
        local_metrics: LocalMetrics {
            cpu_cores: std::thread::available_parallelism()
                .map(|n| n.get() as u16)
                .unwrap_or(1),
            mem_mb: 16384,
            uplink_kbps: 50000,
            nat_type: NatType::Open,
        },
    }
}

/// 自测用的权威配置：一个演示资产、一个区域的租约。票据种子固定，多个演示权威会话发出的票据
/// 可以互验（同一房间、同一把密钥）。
pub fn demo_authority_config() -> AuthorityConfig {
    let logic_data = b"radionoise:core".to_vec();
    let asset_data = b"asset-bytes".to_vec();
    let logic_blob = BlobId(sha256(&logic_data));
    let asset_blob = BlobId(sha256(&asset_data));

    let manifest = ManifestResp {
        logic: vec![LogicEntry {
            logic_id: "radionoise:core".into(),
            blob: logic_blob,
            abi: 1,
            hash: sha256(&logic_data),
            sig: Signature([0; 64]),
        }],
        assets: vec![BlobEntry {
            blob: asset_blob,
            size: asset_data.len() as u32,
            hash: sha256(&asset_data),
            sig: Signature([0; 64]),
        }],
        data: Vec::new(),
        removed: Vec::new(),
        sig: Signature([0; 64]),
    };
    AuthorityConfig {
        world_format_version: 26,
        server_caps: CapabilityBitmap::HOST
            .union(CapabilityBitmap::RELAY)
            .union(CapabilityBitmap::BATCH)
            .union(CapabilityBitmap::CHUNK)
            .union(CapabilityBitmap::PATCH),
        ticket_caps: CapabilityBitmap::HOST
            .union(CapabilityBitmap::SEED)
            .union(CapabilityBitmap::BATCH)
            .union(CapabilityBitmap::CHUNK)
            .union(CapabilityBitmap::PATCH),
        tick_rate: 20,
        pinned_score_rule: [9; 32],
        room_id: RoomId([3; 16]),
        ticket_seed: Some([0x5a; 32]),
        expected_longterm: None,
        player: PlayerId([7; 16]),
        manifest,
        leases: vec![Grant {
            leases: vec![Lease {
                region: WireRegionKey { x: 0, z: 0 },
                owner_uuid: PlayerId([7; 16]),
                epoch: 1,
                expires_at: 1000,
                tick_budget_ms: 50,
                subscribers: Vec::new(),
            }],
            subscribe_only: Vec::new(),
            tick_budget_ms: 50,
        }],
        subscribe_only: Vec::new(),
        tick_budget_ms: 50,
        lease_ttl_ms: 60_000,
        blobs: vec![(logic_blob, logic_data), (asset_blob, asset_data)],
    }
}

fn hex_id(id: &[u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in id {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn parse_hex_id(name: &str) -> Option<[u8; 32]> {
    if name.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, pair) in name.as_bytes().chunks_exact(2).enumerate() {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        out[index] = ((high << 4) | low) as u8;
    }
    Some(out)
}

fn store_blob(dir: &Path, id: &[u8; 32], data: &[u8]) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let name = hex_id(id);
    let temp = dir.join(format!("{name}.tmp"));
    let target = dir.join(&name);
    std::fs::write(&temp, data)?;
    std::fs::rename(&temp, &target)?;
    Ok(())
}

/// 客户端长期身份的种子：读 cache 目录上一级的 identity.key（64 位 hex）；没有或损坏时生成新种子并写回。
pub fn load_or_create_identity(cache_dir: &Path) -> Option<[u8; 32]> {
    let parent = cache_dir.parent()?;
    let path = parent.join("identity.key");
    if let Ok(text) = std::fs::read_to_string(&path) {
        if let Some(seed) = parse_hex_id(text.trim()) {
            return Some(seed);
        }
        eprintln!("radionoise: identity key is unreadable, generating a new one");
    }
    let mut seed = [0u8; 32];
    if getrandom::fill(&mut seed).is_err() {
        eprintln!("radionoise: no random source for a new identity key");
        return None;
    }
    if let Err(error) = std::fs::create_dir_all(parent)
        .and_then(|_| std::fs::write(&path, format!("{}\n", hex_id(&seed))))
    {
        eprintln!("radionoise: cannot write identity key: {error}");
        return None;
    }
    Some(seed)
}

/// 权威公钥 pin 文件：给了服务器地址时按地址分开存 `authority-<label>.key`，否则用 `authority.key`。
fn authority_pin_path(cache_dir: &Path, server: Option<&str>) -> Option<std::path::PathBuf> {
    let parent = cache_dir.parent()?;
    let name = match server.map(str::trim).filter(|label| !label.is_empty()) {
        Some(label) => format!("authority-{}.key", pin_label(label)),
        None => "authority.key".to_string(),
    };
    Some(parent.join(name))
}

/// 服务器地址里不属于文件名的字符换成下划线，最长 80 字节。
fn pin_label(server: &str) -> String {
    let mut out = String::new();
    for ch in server.chars() {
        if out.len() >= 80 {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "server".to_string()
    } else {
        out
    }
}

/// 客户端固定的权威票据签名公钥：读 cache 目录上一级按服务器标签区分的 pin 文件（64 位 hex）。文件损坏时按未固定处理。
pub fn load_authority_pin(cache_dir: &Path, server: Option<&str>) -> Option<[u8; 32]> {
    let path = authority_pin_path(cache_dir, server)?;
    let text = std::fs::read_to_string(path).ok()?;
    parse_hex_id(text.trim())
}

/// 记下首次看到的权威公钥；已有有效内容时不覆盖。返回这次是否写入。
pub fn save_authority_pin(cache_dir: &Path, server: Option<&str>, pubkey: [u8; 32]) -> bool {
    let Some(path) = authority_pin_path(cache_dir, server) else {
        return false;
    };
    if let Ok(text) = std::fs::read_to_string(&path)
        && parse_hex_id(text.trim()).is_some()
    {
        return false;
    }
    if let Some(parent) = path.parent()
        && let Err(error) = std::fs::create_dir_all(parent)
            .and_then(|_| std::fs::write(&path, format!("{}\n", hex_id(&pubkey))))
    {
        eprintln!("radionoise: cannot write authority key: {error}");
        return false;
    }
    true
}

/// 客户端 blob 缓存的默认容量上限（字节）。`config/radionoise/cache-budget` 写十进制字节数可覆盖。
pub const DEFAULT_HOST_CACHE_BUDGET_BYTES: u64 = 512 * 1024 * 1024;
/// 新写入的 blob 在进入淘汰候选前至少保留这么久。
pub const HOST_CACHE_EVICT_GRACE_MS: u64 = 120_000;

/// 客户端缓存的容量上限：读 cache 目录上一级的 `cache-budget`，读不到就用默认值。
pub fn host_cache_budget(cache_dir: &Path) -> u64 {
    let Some(parent) = cache_dir.parent() else {
        return DEFAULT_HOST_CACHE_BUDGET_BYTES;
    };
    let Ok(text) = std::fs::read_to_string(parent.join("cache-budget")) else {
        return DEFAULT_HOST_CACHE_BUDGET_BYTES;
    };
    text.trim()
        .parse::<u64>()
        .ok()
        .filter(|budget| *budget > 0)
        .unwrap_or(DEFAULT_HOST_CACHE_BUDGET_BYTES)
}

/// 按预算清理 blob 缓存，返回被删掉的 id。只删未引用且超过保留期的对象，最旧的优先；
/// 被引用的内容和还在保留期内的对象不删。删完后清掉没有 blob 引用的分块。
pub fn evict_host_cache(cache_dir: &Path, pinned: &HashSet<BlobId>, budget: u64) -> Vec<BlobId> {
    let Ok(entries) = std::fs::read_dir(cache_dir) else {
        return Vec::new();
    };
    let mut stats: Vec<(BlobId, u64, u64)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(id) = parse_hex_id(&name) else {
            continue;
        };
        let Ok(metadata) = std::fs::metadata(&path) else {
            continue;
        };
        let modified = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |elapsed| elapsed.as_millis() as u64);
        stats.push((BlobId(id), metadata.len(), modified));
    }
    let total: u64 = stats.iter().map(|(_, bytes, _)| *bytes).sum();
    if total <= budget {
        return Vec::new();
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64);
    let plan = radionoise_core::cache::eviction_plan(
        &stats,
        pinned,
        budget,
        now_ms,
        HOST_CACHE_EVICT_GRACE_MS,
    );
    let mut removed = Vec::new();
    let mut removed_bytes = 0u64;
    for id in &plan {
        let path = cache_dir.join(hex_id(&id.0));
        if std::fs::remove_file(&path).is_ok() {
            removed.push(*id);
            removed_bytes += stats
                .iter()
                .find(|(entry, _, _)| entry == id)
                .map_or(0, |(_, bytes, _)| *bytes);
        }
    }
    let remaining = total.saturating_sub(removed_bytes);
    if !removed.is_empty() {
        let _ = prune_chunks(cache_dir);
        eprintln!(
            "radionoise: evicted {} unreferenced cached blobs ({removed_bytes} bytes), cache {remaining}/{budget} bytes",
            removed.len()
        );
    }
    if remaining > budget {
        let pinned_bytes: u64 = stats
            .iter()
            .filter(|(id, _, _)| pinned.contains(id))
            .map(|(_, bytes, _)| *bytes)
            .sum();
        eprintln!(
            "radionoise: client cache over budget: {remaining} bytes used, {budget} budget, {pinned_bytes} bytes referenced and kept"
        );
    }
    removed
}

const WAL_FILE: &str = "wal";

fn chunk_dir(cache_dir: &Option<PathBuf>) -> Option<PathBuf> {
    cache_dir.as_ref().map(|dir| dir.join("chunks"))
}

/// 缓存里每个 blob 按默认参数切块，删掉 `chunks/` 下没有被任何缓存 blob 引用的分块文件。
fn prune_chunks(cache_dir: &Path) -> std::io::Result<usize> {
    use std::collections::HashSet;

    let chunks_dir = cache_dir.join("chunks");
    let Ok(chunk_entries) = std::fs::read_dir(&chunks_dir) else {
        return Ok(0);
    };
    let mut referenced: HashSet<[u8; 32]> = HashSet::new();
    if let Ok(blob_entries) = std::fs::read_dir(cache_dir) {
        for entry in blob_entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if parse_hex_id(&name).is_none() {
                continue;
            }
            let Ok(data) = std::fs::read(&path) else {
                continue;
            };
            for part in radionoise_wire::chunking::split(
                &data,
                radionoise_wire::chunking::Chunking::DEFAULT,
            ) {
                referenced.insert(sha256(part));
            }
        }
    }
    let mut removed = 0usize;
    for entry in chunk_entries.flatten() {
        if !entry.path().is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(id) = parse_hex_id(&name) else {
            continue;
        };
        if !referenced.contains(&id) && std::fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

fn load_wal(dir: &Path) -> Vec<u8> {
    std::fs::read(dir.join(WAL_FILE)).unwrap_or_default()
}

fn append_wal(dir: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(WAL_FILE))?;
    file.write_all(bytes)
}

fn flush_wal(dir: &Path) -> std::io::Result<()> {
    match std::fs::OpenOptions::new()
        .write(true)
        .open(dir.join(WAL_FILE))
    {
        Ok(file) => file.sync_all(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn rewrite_wal(dir: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let temp = dir.join("wal.tmp");
    let mut file = std::fs::File::create(&temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&temp, dir.join(WAL_FILE))?;
    if let Ok(directory) = std::fs::File::open(dir) {
        let _ = directory.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("radionoise-wal-{name}-{}", std::process::id()))
    }

    #[test]
    fn wal_file_append_and_rewrite_roundtrip() {
        let dir = temp_dir("roundtrip");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(load_wal(&dir).is_empty());
        append_wal(&dir, b"one").unwrap();
        append_wal(&dir, b"two").unwrap();
        assert_eq!(load_wal(&dir), b"onetwo");
        rewrite_wal(&dir, b"three").unwrap();
        assert_eq!(load_wal(&dir), b"three");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_flush_keeps_appended_bytes() {
        let dir = temp_dir("flush");
        let _ = std::fs::remove_dir_all(&dir);
        flush_wal(&dir).unwrap();
        append_wal(&dir, b"buffered").unwrap();
        flush_wal(&dir).unwrap();
        assert_eq!(load_wal(&dir), b"buffered");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_cache_budget_evicts_only_old_unreferenced_blobs() {
        let dir = temp_dir("cache-budget").join("cache");
        let _ = std::fs::remove_dir_all(temp_dir("cache-budget"));
        std::fs::create_dir_all(&dir).unwrap();
        let old_data = b"old-unreferenced".to_vec();
        let old_id = sha256(&old_data);
        let pinned_data = b"pinned".to_vec();
        let pinned_id = sha256(&pinned_data);
        let young_data = b"young-unreferenced".to_vec();
        let young_id = sha256(&young_data);
        store_blob(&dir, &old_id, &old_data).unwrap();
        store_blob(&dir, &pinned_id, &pinned_data).unwrap();
        store_blob(&dir, &young_id, &young_data).unwrap();
        // 把 old 的修改时间拨回十分钟前，young 保持当前时间。
        let old_time = std::time::SystemTime::now() - std::time::Duration::from_secs(600);
        std::fs::File::options()
            .write(true)
            .open(dir.join(hex_id(&old_id)))
            .unwrap()
            .set_modified(old_time)
            .unwrap();
        let budget = old_data.len() as u64 + pinned_data.len() as u64 + 1;
        let pinned: HashSet<BlobId> = [BlobId(pinned_id)].into_iter().collect();
        let removed = evict_host_cache(&dir, &pinned, budget);
        assert_eq!(removed, vec![BlobId(old_id)]);
        assert!(!dir.join(hex_id(&old_id)).exists());
        assert!(dir.join(hex_id(&pinned_id)).exists());
        assert!(dir.join(hex_id(&young_id)).exists());
        let _ = std::fs::remove_dir_all(temp_dir("cache-budget"));
    }

    #[test]
    fn host_cache_budget_file_overrides_the_default() {
        let root = temp_dir("cache-budget-file");
        let _ = std::fs::remove_dir_all(&root);
        let cache = root.join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        assert_eq!(host_cache_budget(&cache), DEFAULT_HOST_CACHE_BUDGET_BYTES);
        std::fs::write(root.join("cache-budget"), "12345\n").unwrap();
        assert_eq!(host_cache_budget(&cache), 12_345);
        std::fs::write(root.join("cache-budget"), "0").unwrap();
        assert_eq!(host_cache_budget(&cache), DEFAULT_HOST_CACHE_BUDGET_BYTES);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn identity_key_is_persisted_and_reused() {
        let root = temp_dir("identity");
        let _ = std::fs::remove_dir_all(&root);
        let cache = root.join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        let first = load_or_create_identity(&cache).expect("identity");
        let second = load_or_create_identity(&cache).expect("identity again");
        assert_eq!(first, second);
        assert_eq!(
            std::fs::read_to_string(root.join("identity.key")).unwrap().trim(),
            hex_id(&first)
        );
        std::fs::write(root.join("identity.key"), "broken").unwrap();
        let regenerated = load_or_create_identity(&cache).expect("regenerated");
        assert_ne!(first, regenerated);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn authority_pin_is_written_once_and_loaded() {
        let root = temp_dir("authority-pin");
        let _ = std::fs::remove_dir_all(&root);
        let cache = root.join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        assert_eq!(load_authority_pin(&cache, None), None);
        assert!(save_authority_pin(&cache, None, [0x5a; 32]));
        assert!(!save_authority_pin(&cache, None, [0x5b; 32]));
        assert_eq!(load_authority_pin(&cache, None), Some([0x5a; 32]));
        // 损坏的文件不参与固定，下次握手成功后重写。
        std::fs::write(root.join("authority.key"), "broken").unwrap();
        assert_eq!(load_authority_pin(&cache, None), None);
        assert!(save_authority_pin(&cache, None, [0x5c; 32]));
        assert_eq!(load_authority_pin(&cache, None), Some([0x5c; 32]));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn authority_pins_are_kept_per_server() {
        let root = temp_dir("authority-pin-server");
        let _ = std::fs::remove_dir_all(&root);
        let cache = root.join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        assert!(save_authority_pin(&cache, Some("127.0.0.1:25565"), [0x11; 32]));
        assert!(save_authority_pin(&cache, Some("localhost:25565"), [0x22; 32]));
        assert_eq!(
            load_authority_pin(&cache, Some("127.0.0.1:25565")),
            Some([0x11; 32])
        );
        assert_eq!(
            load_authority_pin(&cache, Some("localhost:25565")),
            Some([0x22; 32])
        );
        assert_eq!(load_authority_pin(&cache, None), None);
        assert!(root.join("authority-127.0.0.1_25565.key").exists());
        assert!(root.join("authority-localhost_25565.key").exists());
        assert!(!save_authority_pin(
            &cache,
            Some("127.0.0.1:25565"),
            [0x33; 32]
        ));
        assert_eq!(
            load_authority_pin(&cache, Some("127.0.0.1:25565")),
            Some([0x11; 32])
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn wal_append_creates_the_directory() {
        let dir = temp_dir("mkdir").join("wal");
        let _ = std::fs::remove_dir_all(temp_dir("mkdir"));
        append_wal(&dir, b"first").unwrap();
        assert_eq!(load_wal(&dir), b"first");
        let _ = std::fs::remove_dir_all(temp_dir("mkdir"));
    }

    #[tokio::test]
    async fn chunk_store_load_and_corrupt_entry() {
        use radionoise::adapter::host::Host as HostOps;

        let root = temp_dir("chunkstore");
        let _ = std::fs::remove_dir_all(&root);
        let data = b"chunk-bytes".to_vec();
        let id = sha256(&data);
        let mut host = Host {
            caps: caps(false),
            wasi_ctx: WasiCtxBuilder::new().build(),
            resource_table: ResourceTable::new(),
            clock: 0,
            state_hash: StateHashMode::Unavailable,
            state_hashes: HashMap::new(),
            digest_counts: HashMap::new(),
            cache_dir: Some(root.clone()),
            wal_dir: None,
            realtime: false,
            cache_writes: 0,
        };
        assert!(!HostOps::chunk_has(&mut host, id.to_vec()).await);
        HostOps::chunk_store(&mut host, id.to_vec(), data.clone()).await;
        assert!(HostOps::chunk_has(&mut host, id.to_vec()).await);
        assert_eq!(HostOps::chunk_load(&mut host, id.to_vec()).await, data);

        // 哈希不符的分块不写入。
        let wrong = sha256(b"other");
        HostOps::chunk_store(&mut host, wrong.to_vec(), data.clone()).await;
        assert!(!HostOps::chunk_has(&mut host, wrong.to_vec()).await);

        // 文件被写坏后读不出来，并且从盘上删掉。
        std::fs::write(root.join("chunks").join(hex_id(&id)), b"broken").unwrap();
        assert!(HostOps::chunk_load(&mut host, id.to_vec()).await.is_empty());
        assert!(!HostOps::chunk_has(&mut host, id.to_vec()).await);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn chunk_prune_removes_only_unreferenced_chunks() {
        use radionoise_wire::chunking::{Chunking, split};

        let root = temp_dir("prune");
        let _ = std::fs::remove_dir_all(&root);
        let cache = root.join("cache");
        let chunks = cache.join("chunks");
        let data: Vec<u8> = (0..70_000u32)
            .map(|i| {
                let mut z = u64::from(i).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                (z ^ (z >> 27)) as u8
            })
            .collect();
        let blob = sha256(&data);
        store_blob(&cache, &blob, &data).unwrap();
        let parts = split(&data, Chunking::DEFAULT);
        assert!(parts.len() > 1);
        for part in &parts {
            store_blob(&chunks, &sha256(part), part).unwrap();
        }
        let orphan = b"orphan chunk bytes".to_vec();
        let orphan_id = sha256(&orphan);
        store_blob(&chunks, &orphan_id, &orphan).unwrap();

        assert_eq!(prune_chunks(&cache).unwrap(), 1);
        assert!(!chunks.join(hex_id(&orphan_id)).is_file());
        for part in &parts {
            assert!(chunks.join(hex_id(&sha256(part))).is_file());
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
