//! WASM 组件的 guest 绑定与导出。
use std::sync::Mutex;

use radionoise_wire::messages::{BlobId, Channel, EntityId, Message, MessageType, RegionKey};

wit_bindgen::generate!({
    path: "../../wit",
    world: "core",
    pub_export_macro: true,
});

use radionoise::adapter::{host as host_imports, kernel::capabilities, types::KernelCaps};

use crate::authority::AuthorityCore;
use crate::cache::ContentCache;
use crate::host::Host as HostTrait;
use crate::local::{LocalAuthority, RollbackTarget};
use crate::logic::{LogicConfig, Outgoing};
use crate::peer::{PeerCore, PeerState};

struct PeerLogic {
    peer: PeerCore,
    local: LocalAuthority,
    tick: u64,
    /// 回滚后等宿主取走的回填目标。
    rollbacks: Vec<RollbackTarget>,
}

enum Logic {
    Peer(PeerLogic),
    Authority(AuthorityCore),
}

static LOGIC: Mutex<Option<Logic>> = Mutex::new(None);

struct GuestHost {
    actions: Vec<Outgoing>,
}

impl HostTrait for GuestHost {
    fn send(&mut self, channel: Channel, corr_id: u32, message: Message) {
        let payload = message.encode_payload().expect("message payload encodes");
        self.actions.push(Outgoing {
            channel: channel.code(),
            corr_id,
            kind: message.kind().code(),
            payload,
        });
    }

    fn now_ms(&mut self) -> u64 {
        host_imports::now_ms()
    }

    fn random(&mut self, out: &mut [u8]) {
        let bytes = host_imports::random(out.len() as u32);
        out.copy_from_slice(&bytes);
    }

    fn state_hash(&mut self, region: RegionKey) -> Option<[u8; 32]> {
        host_imports::state_hash(region.x, region.z).try_into().ok()
    }

    fn digest_counts(&mut self, region: RegionKey) -> (u64, u64, u64, u64) {
        host_imports::digest_counts(region.x, region.z)
    }

    fn cache_load(&mut self) -> Vec<BlobId> {
        host_imports::cache_load()
            .into_iter()
            .filter_map(|id| Some(BlobId(id.try_into().ok()?)))
            .collect()
    }

    fn cache_store(&mut self, blob: BlobId, data: &[u8]) {
        host_imports::cache_store(&blob.0, data);
    }

    fn cache_remove(&mut self, blob: BlobId) {
        host_imports::cache_remove(&blob.0);
    }

    fn cache_read(&mut self, blob: BlobId) -> Vec<u8> {
        host_imports::cache_read(&blob.0)
    }

    fn wal_load(&mut self) -> Vec<u8> {
        host_imports::wal_load()
    }

    fn wal_append(&mut self, bytes: &[u8]) {
        host_imports::wal_append(bytes);
    }

    fn wal_flush(&mut self) {
        host_imports::wal_flush();
    }

    fn wal_rewrite(&mut self, bytes: &[u8]) {
        host_imports::wal_rewrite(bytes);
    }

    fn chunk_has(&mut self, id: BlobId) -> bool {
        host_imports::chunk_has(&id.0)
    }

    fn chunk_load(&mut self, id: BlobId) -> Vec<u8> {
        host_imports::chunk_load(&id.0)
    }

    fn chunk_store(&mut self, id: BlobId, data: &[u8]) {
        host_imports::chunk_store(&id.0, data);
    }

    fn chunk_prune(&mut self) {
        host_imports::chunk_prune();
    }
}

struct Core;

impl exports::radionoise::adapter::lifecycle::Guest for Core {
    fn capabilities() -> KernelCaps {
        capabilities()
    }
}

impl exports::radionoise::adapter::logic::Guest for Core {
    fn init(config: Vec<u8>) -> Result<(), String> {
        let config: LogicConfig = postcard::from_bytes(&config).map_err(|e| e.to_string())?;
        let logic = match config {
            LogicConfig::Peer(config) => Logic::Peer(PeerLogic {
                peer: PeerCore::new(config, ContentCache::new()),
                local: LocalAuthority::new(),
                tick: 0,
                rollbacks: Vec::new(),
            }),
            LogicConfig::Authority(config) => Logic::Authority(AuthorityCore::new(config)),
        };
        *LOGIC
            .lock()
            .map_err(|_| "logic lock poisoned".to_string())? = Some(logic);
        Ok(())
    }

    fn start() -> Result<Vec<u8>, String> {
        let mut host = GuestHost {
            actions: Vec::new(),
        };
        if let Some(Logic::Peer(logic)) = LOGIC
            .lock()
            .map_err(|_| "logic lock poisoned".to_string())?
            .as_mut()
        {
            logic.peer.preload(&mut host);
            logic.peer.start(&mut host);
        }
        postcard::to_allocvec(&host.actions).map_err(|e| e.to_string())
    }

    fn handle(corr_id: u32, kind: u16, payload: Vec<u8>) -> Result<Vec<u8>, String> {
        let kind = MessageType::from_code(kind)
            .ok_or_else(|| format!("unknown message type {kind}"))?;
        let message = Message::decode(kind, &payload).map_err(|e| e.to_string())?;
        let mut host = GuestHost {
            actions: Vec::new(),
        };
        let mut guard = LOGIC.lock().map_err(|_| "logic lock poisoned".to_string())?;
        match guard
            .as_mut()
            .ok_or_else(|| "logic not initialized".to_string())?
        {
            Logic::Peer(logic) => logic
                .peer
                .handle(&mut host, corr_id, message)
                .map_err(|e| format!("{e:?}"))?,
            Logic::Authority(authority) => authority
                .handle(&mut host, corr_id, message)
                .map_err(|e| format!("{e:?}"))?,
        }
        postcard::to_allocvec(&host.actions).map_err(|e| e.to_string())
    }

    fn tick() -> Result<Vec<u8>, String> {
        let mut host = GuestHost {
            actions: Vec::new(),
        };
        if let Some(Logic::Peer(logic)) = LOGIC
            .lock()
            .map_err(|_| "logic lock poisoned".to_string())?
            .as_mut()
        {
            logic.peer.on_tick(&mut host);
            logic.tick = logic.tick.max(logic.local.game_tick());
            logic.tick = logic.tick.saturating_add(1);
            logic.local.advance(logic.tick);
            let report = logic.local.drive(&mut host, &mut logic.peer);
            if let Some(rollback) = report.rollback {
                let entries = logic
                    .peer
                    .checkpoints()
                    .state_at(rollback.region, rollback.epoch, rollback.tick)
                    .map(<[_]>::to_vec)
                    .unwrap_or_default();
                logic.rollbacks.push(RollbackTarget {
                    region: rollback.region,
                    epoch: rollback.epoch,
                    tick: rollback.tick,
                    entries,
                });
            }
        }
        postcard::to_allocvec(&host.actions).map_err(|e| e.to_string())
    }

    fn report_assets(applied: bool, detail: String) -> Result<Vec<u8>, String> {
        let mut host = GuestHost {
            actions: Vec::new(),
        };
        if let Some(Logic::Peer(logic)) = LOGIC
            .lock()
            .map_err(|_| "logic lock poisoned".to_string())?
            .as_mut()
        {
            logic.peer.report_assets(&mut host, applied, detail);
        }
        postcard::to_allocvec(&host.actions).map_err(|e| e.to_string())
    }

    fn local_chunk(
        region_x: i32,
        region_z: i32,
        chunk_x: i32,
        chunk_z: i32,
        state: Vec<u8>,
        blob: Vec<u8>,
    ) -> Result<(bool, Vec<u8>), String> {
        let mut host = GuestHost {
            actions: Vec::new(),
        };
        let mut guard = LOGIC.lock().map_err(|_| "logic lock poisoned".to_string())?;
        let Some(Logic::Peer(logic)) = guard.as_mut() else {
            return Err("logic is not a peer".to_string());
        };
        if logic.peer.state() != PeerState::Ready {
            let frames = postcard::to_allocvec(&host.actions).map_err(|e| e.to_string())?;
            return Ok((false, frames));
        }
        let region = RegionKey {
            x: region_x,
            z: region_z,
        };
        let Some(lease_epoch) = logic.peer.grant().and_then(|grant| {
            grant
                .leases
                .iter()
                .find(|lease| lease.region == region)
                .map(|lease| lease.epoch)
        }) else {
            let frames = postcard::to_allocvec(&host.actions).map_err(|e| e.to_string())?;
            return Ok((false, frames));
        };
        let Ok(state): Result<[u8; 32], _> = state.try_into() else {
            return Err("state hash must be 32 bytes".to_string());
        };
        if logic.local.owner(region).map(|owner| owner.epoch()) != Some(lease_epoch) {
            // 重进时本地 tick 从头数，权威的增量在旧 tick 上；用已知的最新检查点 tick 给本地时钟一个下限。
            let floor = logic
                .peer
                .checkpoints()
                .latest_tick_for(region, lease_epoch)
                .unwrap_or(0)
                .max(logic.tick);
            // 已收到的检查点 tree 当基线；更早的 WAL 记录只续序号，不再重放。
            let entries = logic
                .peer
                .checkpoints()
                .state_at(region, lease_epoch, floor)
                .map(<[_]>::to_vec)
                .unwrap_or_default();
            logic
                .local
                .attach(&mut host, region, lease_epoch, floor, &entries);
            logic.tick = logic.tick.max(logic.local.game_tick());
        }
        let blob_id = BlobId(crate::cache::sha256(&blob));
        host.cache_store(blob_id, &blob);
        let chunk = radionoise_wire::checkpoint::ChunkPos {
            x: chunk_x,
            z: chunk_z,
        };
        let accepted = logic
            .local
            .set_chunk(&mut host, region, chunk, blob_id, state)
            .is_ok();
        let frames = postcard::to_allocvec(&host.actions).map_err(|e| e.to_string())?;
        Ok((accepted, frames))
    }

    fn local_commit(region_x: i32, region_z: i32) -> Result<(bool, Vec<u8>), String> {
        let mut host = GuestHost {
            actions: Vec::new(),
        };
        let mut guard = LOGIC.lock().map_err(|_| "logic lock poisoned".to_string())?;
        let Some(Logic::Peer(logic)) = guard.as_mut() else {
            return Err("logic is not a peer".to_string());
        };
        if logic.peer.state() != PeerState::Ready {
            let empty = postcard::to_allocvec(&host.actions).map_err(|e| e.to_string())?;
            return Ok((false, empty));
        }
        let region = RegionKey {
            x: region_x,
            z: region_z,
        };
        let accepted = logic
            .local
            .checkpoint_now(&mut host, &mut logic.peer, region);
        let frames = postcard::to_allocvec(&host.actions).map_err(|e| e.to_string())?;
        Ok((accepted, frames))
    }

    fn local_epoch(region_x: i32, region_z: i32) -> Option<u64> {
        match LOGIC.lock() {
            Ok(guard) => match guard.as_ref() {
                Some(Logic::Peer(logic)) => logic
                    .local
                    .owner(RegionKey {
                        x: region_x,
                        z: region_z,
                    })
                    .map(|owner| owner.epoch()),
                _ => None,
            },
            Err(_) => None,
        }
    }

    fn handover_begin(
        entity: Vec<u8>,
        state: Vec<u8>,
        from_epoch: u64,
        to_epoch: u64,
    ) -> Result<(bool, Vec<u8>), String> {
        let Ok(entity): Result<[u8; 16], _> = entity.try_into() else {
            return Err("entity must be 16 bytes".to_string());
        };
        let mut host = GuestHost {
            actions: Vec::new(),
        };
        let mut guard = LOGIC.lock().map_err(|_| "logic lock poisoned".to_string())?;
        let Some(Logic::Peer(logic)) = guard.as_mut() else {
            return Err("logic is not a peer".to_string());
        };
        let accepted = logic
            .peer
            .begin_handover(&mut host, EntityId(entity), state, from_epoch, to_epoch);
        let frames = postcard::to_allocvec(&host.actions).map_err(|e| e.to_string())?;
        Ok((accepted, frames))
    }

    fn handover_frozen(entity: Vec<u8>) -> bool {
        let Ok(entity): Result<[u8; 16], _> = entity.try_into() else {
            return false;
        };
        match LOGIC.lock() {
            Ok(guard) => match guard.as_ref() {
                Some(Logic::Peer(logic)) => logic.peer.handover_frozen(EntityId(entity)),
                _ => false,
            },
            Err(_) => false,
        }
    }

    fn handover_cancel(entity: Vec<u8>) -> bool {
        let Ok(entity): Result<[u8; 16], _> = entity.try_into() else {
            return false;
        };
        match LOGIC.lock() {
            Ok(mut guard) => match guard.as_mut() {
                Some(Logic::Peer(logic)) => logic.peer.cancel_handover(EntityId(entity)),
                _ => false,
            },
            Err(_) => false,
        }
    }

    fn handle_peer(corr_id: u32, kind: u16, payload: Vec<u8>) -> Result<Vec<u8>, String> {
        let kind = MessageType::from_code(kind)
            .ok_or_else(|| format!("unknown message type {kind}"))?;
        let message = Message::decode(kind, &payload).map_err(|e| e.to_string())?;
        let mut host = GuestHost {
            actions: Vec::new(),
        };
        let mut guard = LOGIC.lock().map_err(|_| "logic lock poisoned".to_string())?;
        let Some(Logic::Peer(logic)) = guard.as_mut() else {
            return Err("logic is not a peer".to_string());
        };
        logic
            .peer
            .handle_peer(&mut host, corr_id, message)
            .map_err(|e| format!("{e:?}"))?;
        postcard::to_allocvec(&host.actions).map_err(|e| e.to_string())
    }

    fn adopted_count() -> u32 {
        match LOGIC.lock() {
            Ok(guard) => match guard.as_ref() {
                Some(Logic::Peer(logic)) => logic.peer.adopted_count(),
                _ => 0,
            },
            Err(_) => 0,
        }
    }

    fn set_c1_endpoints(endpoints: Vec<String>) -> Result<(bool, Vec<u8>), String> {
        let mut host = GuestHost {
            actions: Vec::new(),
        };
        let mut guard = LOGIC.lock().map_err(|_| "logic lock poisoned".to_string())?;
        let Some(Logic::Peer(logic)) = guard.as_mut() else {
            return Ok((false, Vec::new()));
        };
        let sent = logic.peer.set_peer_endpoints(&mut host, &endpoints);
        let frames = postcard::to_allocvec(&host.actions).map_err(|e| e.to_string())?;
        Ok((sent, frames))
    }

    fn cache_pinned() -> Vec<u8> {
        let pinned = match LOGIC.lock() {
            Ok(guard) => match guard.as_ref() {
                Some(Logic::Peer(logic)) => {
                    let mut blobs = logic.peer.pinned_content();
                    blobs.extend(logic.local.referenced_content());
                    blobs.sort_by_key(|blob| blob.0);
                    blobs.dedup();
                    blobs
                }
                _ => Vec::new(),
            },
            Err(_) => Vec::new(),
        };
        postcard::to_allocvec(&pinned).unwrap_or_default()
    }

    fn forget_cached(ids: Vec<Vec<u8>>) {
        let Ok(mut guard) = LOGIC.lock() else {
            return;
        };
        let Some(Logic::Peer(logic)) = guard.as_mut() else {
            return;
        };
        let blobs: Vec<BlobId> = ids
            .into_iter()
            .filter_map(|id| <[u8; 32]>::try_from(id).ok().map(BlobId))
            .collect();
        logic.peer.forget_cached(&blobs);
    }

    fn c1_peers() -> Vec<u8> {
        let peers = match LOGIC.lock() {
            Ok(guard) => match guard.as_ref() {
                Some(Logic::Peer(logic)) => logic.peer.peers().to_vec(),
                _ => Vec::new(),
            },
            Err(_) => Vec::new(),
        };
        postcard::to_allocvec(&peers).unwrap_or_default()
    }

    fn c1_identity() -> Vec<u8> {
        let identity = match LOGIC.lock() {
            Ok(guard) => match guard.as_ref() {
                Some(Logic::Peer(logic)) => logic.peer.c1_identity(),
                _ => None,
            },
            Err(_) => None,
        };
        postcard::to_allocvec(&identity).unwrap_or_default()
    }

    fn take_rollback() -> Vec<u8> {
        let targets = match LOGIC.lock() {
            Ok(mut guard) => match guard.as_mut() {
                Some(Logic::Peer(logic)) => std::mem::take(&mut logic.rollbacks),
                _ => Vec::new(),
            },
            Err(_) => Vec::new(),
        };
        postcard::to_allocvec(&targets).unwrap_or_default()
    }

    fn take_adopted() -> Vec<u8> {
        let adopted = match LOGIC.lock() {
            Ok(mut guard) => match guard.as_mut() {
                Some(Logic::Peer(logic)) => logic.peer.take_adopted(),
                _ => Vec::new(),
            },
            Err(_) => Vec::new(),
        };
        postcard::to_allocvec(&adopted).unwrap_or_default()
    }

    fn fetch_progress() -> (u64, u64, bool) {
        match LOGIC.lock() {
            Ok(guard) => match guard.as_ref() {
                Some(Logic::Peer(logic)) => logic.peer.fetch_progress(),
                _ => (0, 0, false),
            },
            Err(_) => (0, 0, false),
        }
    }

    fn set_focus(x: i32, z: i32) {
        if let Ok(mut guard) = LOGIC.lock()
            && let Some(Logic::Peer(logic)) = guard.as_mut()
        {
            logic
                .peer
                .set_focus(Some(radionoise_wire::checkpoint::ChunkPos { x, z }));
        }
    }

    fn server_caps() -> u32 {
        match LOGIC.lock() {
            Ok(guard) => match guard.as_ref() {
                Some(Logic::Peer(logic)) => logic.peer.server_caps().0,
                _ => 0,
            },
            Err(_) => 0,
        }
    }

    fn status() -> u8 {
        match LOGIC.lock() {
            Ok(guard) => match guard.as_ref() {
                None => 255,
                Some(Logic::Peer(logic)) => logic.peer.state().code(),
                Some(Logic::Authority(authority)) => authority.state().code(),
            },
            Err(_) => 255,
        }
    }
}

export!(Core);
