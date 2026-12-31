//! WASM 组件的 guest 绑定与导出。
use std::sync::Mutex;

use radionoise_wire::messages::{BlobId, Channel, Message, MessageType, RegionKey};

wit_bindgen::generate!({
    path: "../../wit",
    world: "core",
    pub_export_macro: true,
});

use radionoise::adapter::{host as host_imports, kernel::capabilities, types::KernelCaps};

use crate::authority::AuthorityCore;
use crate::cache::ContentCache;
use crate::host::Host as HostTrait;
use crate::logic::{LogicConfig, Outgoing};
use crate::peer::PeerCore;

enum Logic {
    Peer(PeerCore),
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
            LogicConfig::Peer(config) => Logic::Peer(PeerCore::new(config, ContentCache::new())),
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
        if let Some(Logic::Peer(peer)) = LOGIC
            .lock()
            .map_err(|_| "logic lock poisoned".to_string())?
            .as_mut()
        {
            peer.preload(&mut host);
            peer.start(&mut host);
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
            Logic::Peer(peer) => peer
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
        if let Some(Logic::Peer(peer)) = LOGIC
            .lock()
            .map_err(|_| "logic lock poisoned".to_string())?
            .as_mut()
        {
            peer.on_tick(&mut host);
        }
        postcard::to_allocvec(&host.actions).map_err(|e| e.to_string())
    }

    fn report_assets(applied: bool, detail: String) -> Result<Vec<u8>, String> {
        let mut host = GuestHost {
            actions: Vec::new(),
        };
        if let Some(Logic::Peer(peer)) = LOGIC
            .lock()
            .map_err(|_| "logic lock poisoned".to_string())?
            .as_mut()
        {
            peer.report_assets(&mut host, applied, detail);
        }
        postcard::to_allocvec(&host.actions).map_err(|e| e.to_string())
    }

    fn fetch_progress() -> (u64, u64, bool) {
        match LOGIC.lock() {
            Ok(guard) => match guard.as_ref() {
                Some(Logic::Peer(peer)) => peer.fetch_progress(),
                _ => (0, 0, false),
            },
            Err(_) => (0, 0, false),
        }
    }

    fn set_focus(x: i32, z: i32) {
        if let Ok(mut guard) = LOGIC.lock()
            && let Some(Logic::Peer(peer)) = guard.as_mut()
        {
            peer.set_focus(Some(radionoise_wire::checkpoint::ChunkPos { x, z }));
        }
    }

    fn server_caps() -> u32 {
        match LOGIC.lock() {
            Ok(guard) => match guard.as_ref() {
                Some(Logic::Peer(peer)) => peer.server_caps().0,
                _ => 0,
            },
            Err(_) => 0,
        }
    }

    fn status() -> u8 {
        match LOGIC.lock() {
            Ok(guard) => match guard.as_ref() {
                None => 255,
                Some(Logic::Peer(peer)) => peer.state().code(),
                Some(Logic::Authority(authority)) => authority.state().code(),
            },
            Err(_) => 255,
        }
    }
}

export!(Core);
