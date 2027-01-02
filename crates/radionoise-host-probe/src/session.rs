//! 客户端宿主会话：一个组件实例 + 一条逻辑（加入方或权威演示）。
//! 网线之外只差一层 FFI；帧的进出与插件走同一条 `Frame` 编解码。

use super::*;

use radionoise_core::RollbackTarget;
use radionoise_core::handover::Adopted;
use radionoise_core::peer::C1Identity;
use radionoise_wire::FRAME_VERSION;
use radionoise_wire::frame::Frame;
use radionoise_wire::messages::{BlobId, Channel, Message, MessageType, PeerEntry, PlayerId};

/// 会话角色。权威只用于自测；客户端用加入方。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Peer,
    Authority,
}

/// 一个组件实例。保持 Store 与绑定在一起，所有调用串行进行。
pub struct Session {
    store: Store<Host>,
    bindings: Core,
    /// 最近一次 MANIFEST_RESP 的 assets 列表；资源包就是这些 blob。
    assets: Vec<BlobId>,
    /// C1 直连：监听端点与最多一条活动链路。
    c1: Option<C1Manager>,
    /// 只接受这个对等方的 C1 连接；`None` 时不限。
    c1_target: Option<PlayerId>,
    /// 会话 tick 计数，用来定期检查客户端缓存预算。
    cache_ticks: u64,
    /// 上次检查时宿主写缓存的次数。
    seen_cache_writes: u64,
    /// 宿主缓存目录；记权威公钥到它的上一级。
    cache_dir: Option<std::path::PathBuf>,
    /// 服务器地址标签；权威公钥按它分开存。
    server_label: Option<String>,
    /// 已经记下或读入了权威公钥。
    pin_recorded: bool,
}

impl Session {
    pub async fn open(
        wasm: &str,
        role: Role,
        cache_dir: Option<&Path>,
        server: Option<&str>,
    ) -> wasmtime::Result<Self> {
        let engine = Engine::default();
        let component = Component::from_file(&engine, Path::new(wasm))?;
        let mut linker = Linker::new(&engine);
        wasmtime_wasi::p3::add_to_linker(&mut linker)?;
        Core::add_to_linker::<_, HasSelf<_>>(&mut linker, |state: &mut Host| state)?;

        let (caps, mut config) = match role {
            Role::Peer => (
                caps(true),
                LogicConfig::Peer(peer_config()),
            ),
            Role::Authority => (
                caps(false),
                LogicConfig::Authority(demo_authority_config()),
            ),
        };
        let mut pin_recorded = true;
        if let LogicConfig::Peer(peer) = &mut config
            && let Some(directory) = cache_dir
        {
            peer.longterm_seed = crate::load_or_create_identity(directory);
            peer.expected_authority = crate::load_authority_pin(directory, server);
            pin_recorded = peer.expected_authority.is_some();
        }
        let mut store = Store::new(
            &engine,
            Host {
                caps,
                wasi_ctx: WasiCtxBuilder::new().build(),
                resource_table: ResourceTable::new(),
                clock: 0,
                state_hash: StateHashMode::Unavailable,
                state_hashes: std::collections::HashMap::new(),
                digest_counts: std::collections::HashMap::new(),
                cache_dir: cache_dir.map(Path::to_path_buf),
                wal_dir: cache_dir
                    .and_then(Path::parent)
                    .map(|parent| parent.join("wal")),
                realtime: true,
                cache_writes: 0,
            },
        );
        let bindings = Core::instantiate_async(&mut store, &component, &linker).await?;
        let config = postcard::to_allocvec(&config).expect("encode logic config");
        bindings
            .radionoise_adapter_logic()
            .call_init(&mut store, &config)
            .await?
            .map_err(wasmtime::Error::msg)?;
        Ok(Self {
            store,
            bindings,
            assets: Vec::new(),
            c1: None,
            c1_target: None,
            cache_ticks: 0,
            seen_cache_writes: 0,
            cache_dir: cache_dir.map(Path::to_path_buf),
            server_label: server.map(str::to_string),
            pin_recorded,
        })
    }

    pub fn assets(&self) -> &[BlobId] {
        &self.assets
    }

    pub async fn start(&mut self) -> wasmtime::Result<Vec<Vec<u8>>> {
        let out = self
            .bindings
            .radionoise_adapter_logic()
            .call_start(&mut self.store)
            .await?
            .map_err(wasmtime::Error::msg)?;
        decode_actions(&out)
    }

    /// 喂一个完整帧（含长度前缀），返回要发出去的完整帧。
    /// 发起边界实体交接，返回是否发出与对等通道（C1）的帧。
    pub async fn handover_begin(
        &mut self,
        entity: &[u8],
        state: &[u8],
        from_epoch: u64,
        to_epoch: u64,
    ) -> wasmtime::Result<(bool, Vec<Vec<u8>>)> {
        let (accepted, out) = self
            .bindings
            .radionoise_adapter_logic()
            .call_handover_begin(&mut self.store, entity, state, from_epoch, to_epoch)
            .await?
            .map_err(wasmtime::Error::msg)?;
        Ok((accepted, decode_peer_actions(&out)?))
    }

    /// 实体是否正因交接被冻结。
    pub async fn handover_frozen(&mut self, entity: &[u8]) -> wasmtime::Result<bool> {
        self.bindings
            .radionoise_adapter_logic()
            .call_handover_frozen(&mut self.store, entity)
            .await
    }

    /// 取消发端交接并解冻。
    pub async fn handover_cancel(&mut self, entity: &[u8]) -> wasmtime::Result<bool> {
        self.bindings
            .radionoise_adapter_logic()
            .call_handover_cancel(&mut self.store, entity)
            .await
    }

    /// 处理一条对等通道（C1）收到的帧，返回对等通道要发出去的帧。
    pub async fn handle_peer_frame(&mut self, bytes: &[u8]) -> wasmtime::Result<Vec<Vec<u8>>> {
        let frame = Frame::decode(bytes).map_err(|e| wasmtime::Error::msg(e.to_string()))?;
        let out = self
            .bindings
            .radionoise_adapter_logic()
            .call_handle_peer(
                &mut self.store,
                frame.corr_id,
                frame.kind.code(),
                &frame.payload,
            )
            .await?
            .map_err(wasmtime::Error::msg)?;
        decode_peer_actions(&out)
    }

    /// 已接管、等适配器补 tick 的实体数量。
    pub async fn adopted_count(&mut self) -> wasmtime::Result<u32> {
        self.bindings
            .radionoise_adapter_logic()
            .call_adopted_count(&mut self.store)
            .await
    }

    /// 取走本机权威按权威检查点回滚后的回填目标。
    pub async fn take_rollback(&mut self) -> wasmtime::Result<Vec<RollbackTarget>> {
        let out = self
            .bindings
            .radionoise_adapter_logic()
            .call_take_rollback(&mut self.store)
            .await?;
        postcard::from_bytes(&out).map_err(|e| wasmtime::Error::msg(e.to_string()))
    }

    /// 取走全部接管结果，按接管到达顺序。
    pub async fn take_adopted(&mut self) -> wasmtime::Result<Vec<Adopted>> {
        let out = self
            .bindings
            .radionoise_adapter_logic()
            .call_take_adopted(&mut self.store)
            .await?;
        postcard::from_bytes(&out).map_err(|e| wasmtime::Error::msg(e.to_string()))
    }

    pub async fn handle_frame(&mut self, bytes: &[u8]) -> wasmtime::Result<Vec<Vec<u8>>> {
        let frame = Frame::decode(bytes).map_err(|e| wasmtime::Error::msg(e.to_string()))?;
        let manifest_assets = if frame.kind == MessageType::ManifestResp
            && let Ok(Message::ManifestResp(resp)) = frame.message()
        {
            Some(resp.assets.iter().map(|entry| entry.blob).collect::<Vec<_>>())
        } else {
            None
        };
        // Ready 里收到的清单是预取用的，不换已安装的资源包列表。
        let was_ready = self.status().await? == 5;
        let out = self
            .bindings
            .radionoise_adapter_logic()
            .call_handle(
                &mut self.store,
                frame.corr_id,
                frame.kind.code(),
                &frame.payload,
            )
            .await?
            .map_err(wasmtime::Error::msg)?;
        // 清单验签不过时核心进入 Failed（7），这份资产列表不交给调用方。
        if let Some(assets) = manifest_assets
            && !was_ready
            && self.status().await? != 7
        {
            self.assets = assets;
        }
        decode_actions(&out)
    }

    pub async fn tick(&mut self) -> wasmtime::Result<Vec<Vec<u8>>> {
        let received = match self.c1.as_mut() {
            Some(c1) => c1.take_frames(),
            None => Vec::new(),
        };
        for bytes in received {
            let frame = Frame::decode(&bytes).map_err(|e| wasmtime::Error::msg(e.to_string()))?;
            let handled = self
                .bindings
                .radionoise_adapter_logic()
                .call_handle_peer(
                    &mut self.store,
                    frame.corr_id,
                    frame.kind.code(),
                    &frame.payload,
                )
                .await?;
            match handled {
                Ok(actions) => {
                    let replies = decode_peer_actions(&actions)?;
                    self.send_c1_frames(&replies);
                }
                Err(message) => {
                    eprintln!("radionoise: dropping C1 peer frame: {message}");
                }
            }
        }
        let out = self
            .bindings
            .radionoise_adapter_logic()
            .call_tick(&mut self.store)
            .await?
            .map_err(wasmtime::Error::msg)?;
        let (control, peer) = decode_actions_by_channel(&out)?;
        self.send_c1_frames(&peer);
        // 首次握手成功后记下权威的票据签名公钥；之后的连接要求同一把。
        let directory = self.cache_dir.clone();
        if !self.pin_recorded
            && let Some(directory) = directory
            && let Ok(Some(identity)) = self.c1_identity().await
        {
            crate::save_authority_pin(
                &directory,
                self.server_label.as_deref(),
                identity.authority_pubkey,
            );
            self.pin_recorded = true;
        }
        self.check_cache_budget().await?;
        Ok(control)
    }

    /// 写缓存后或每 30 秒检查一次客户端缓存预算；只淘汰未引用且超过保留期的对象，
    /// 淘汰后通知核心把元数据一起丢掉，之后缺了会重新拉取。
    async fn check_cache_budget(&mut self) -> wasmtime::Result<()> {
        self.cache_ticks = self.cache_ticks.wrapping_add(1);
        // 前 30 秒不淘汰：等玩家拿到租约、本地权威挂上区域表，保留集才完整。
        if self.cache_ticks < 600 {
            return Ok(());
        }
        let writes = self.store.data().cache_writes;
        let dirty = writes != self.seen_cache_writes;
        if !dirty && self.cache_ticks % 600 != 0 {
            return Ok(());
        }
        self.seen_cache_writes = writes;
        let Some(dir) = self.store.data().cache_dir.clone() else {
            return Ok(());
        };
        let bytes = self
            .bindings
            .radionoise_adapter_logic()
            .call_cache_pinned(&mut self.store)
            .await?;
        if bytes.is_empty() {
            return Ok(());
        }
        let pinned: Vec<BlobId> =
            postcard::from_bytes(&bytes).map_err(|e| wasmtime::Error::msg(e.to_string()))?;
        if pinned.is_empty() {
            return Ok(());
        }
        let pinned: std::collections::HashSet<BlobId> = pinned.into_iter().collect();
        let budget = crate::host_cache_budget(&dir);
        let removed = crate::evict_host_cache(&dir, &pinned, budget);
        if removed.is_empty() {
            return Ok(());
        }
        let ids: Vec<Vec<u8>> = removed.iter().map(|id| id.0.to_vec()).collect();
        let _ = self
            .bindings
            .radionoise_adapter_logic()
            .call_forget_cached(&mut self.store, &ids)
            .await;
        Ok(())
    }

    fn send_c1_frames(&mut self, frames: &[Vec<u8>]) {
        let Some(c1) = self.c1.as_mut() else {
            return;
        };
        for frame in frames {
            if let Err(error) = c1.send_frame(frame.clone()) {
                eprintln!("radionoise: C1 send failed: {error}");
            }
        }
    }

    /// 当前会话的 C1 身份；还没握手时为 `None`。
    pub async fn c1_identity(&mut self) -> wasmtime::Result<Option<C1Identity>> {
        let bytes = self
            .bindings
            .radionoise_adapter_logic()
            .call_c1_identity(&mut self.store)
            .await?;
        if bytes.is_empty() {
            return Ok(None);
        }
        postcard::from_bytes::<Option<C1Identity>>(&bytes)
            .map_err(|e| wasmtime::Error::msg(e.to_string()))
    }

    /// 权威最近一次 `PEER_LIST` 给的同房间对等方。
    pub async fn c1_peers(&mut self) -> wasmtime::Result<Vec<PeerEntry>> {
        let bytes = self
            .bindings
            .radionoise_adapter_logic()
            .call_c1_peers(&mut self.store)
            .await?;
        postcard::from_bytes(&bytes).map_err(|e| wasmtime::Error::msg(e.to_string()))
    }

    /// 启动 C1 监听并让核心上报候选地址，返回要经 C0 发出去的帧。
    pub async fn c1_listen(&mut self) -> wasmtime::Result<Vec<Vec<u8>>> {
        if self.c1.as_ref().is_some_and(C1Manager::listening) {
            return Ok(Vec::new());
        }
        let Some(identity) = self.c1_identity().await? else {
            return Err(wasmtime::Error::msg("会话还没握手，拿不到 C1 身份"));
        };
        let mut manager = C1Manager::listen(identity).map_err(wasmtime::Error::msg)?;
        manager.set_expected(self.c1_target);
        self.c1 = Some(manager);
        let endpoints = self.c1.as_ref().map(C1Manager::endpoints).unwrap_or_default();
        self.set_c1_endpoints(&endpoints).await
    }

    /// 把候选地址交给核心；核心按状态立刻发 `PEER_ENDPOINT` 或等进入 Ready。
    pub async fn set_c1_endpoints(
        &mut self,
        endpoints: &[String],
    ) -> wasmtime::Result<Vec<Vec<u8>>> {
        let out = self
            .bindings
            .radionoise_adapter_logic()
            .call_set_c1_endpoints(&mut self.store, endpoints)
            .await?
            .map_err(wasmtime::Error::msg)?;
        decode_actions(&out.1)
    }

    /// 拨号到一个对等方；正在连接或已有链路时返回 false。
    pub async fn c1_connect(&mut self, endpoint: &str) -> wasmtime::Result<bool> {
        if self.c1.is_none() {
            let Some(identity) = self.c1_identity().await? else {
                return Ok(false);
            };
            let mut manager = C1Manager::new(identity);
            manager.set_expected(self.c1_target);
            self.c1 = Some(manager);
        }
        let started = self
            .c1
            .as_mut()
            .ok_or_else(|| wasmtime::Error::msg("C1 manager missing"))?
            .connect(endpoint)
            .map_err(wasmtime::Error::msg)?;
        Ok(started)
    }

    /// 只接受这个对等方的 C1 连接；`None` 时不限。
    pub fn c1_target(&mut self, peer: Option<PlayerId>) {
        self.c1_target = peer;
        if let Some(manager) = self.c1.as_ref() {
            manager.set_expected(peer);
        }
    }

    /// 发一条完整帧到 C1 对端；没有链路时返回 false。
    pub fn c1_send(&mut self, frame: Vec<u8>) -> Result<bool, String> {
        Frame::decode(&frame).map_err(|error| error.to_string())?;
        let Some(c1) = self.c1.as_mut() else {
            return Ok(false);
        };
        c1.send_frame(frame)
    }

    pub fn c1_status(&self) -> u8 {
        self.c1.as_ref().map_or(0, C1Manager::status)
    }

    pub fn c1_endpoints(&self) -> Vec<String> {
        self.c1.as_ref().map(C1Manager::endpoints).unwrap_or_default()
    }

    pub fn c1_error(&self) -> Option<String> {
        self.c1.as_ref().and_then(C1Manager::last_error)
    }

    pub fn c1_stop(&mut self) {
        if let Some(mut c1) = self.c1.take() {
            c1.stop();
        }
    }

    /// 报告清单里资源包的安装结果，返回 `ASSET_REPORT` 的出站帧。
    pub async fn report_assets(
        &mut self,
        applied: bool,
        detail: &str,
    ) -> wasmtime::Result<Vec<Vec<u8>>> {
        let out = self
            .bindings
            .radionoise_adapter_logic()
            .call_report_assets(&mut self.store, applied, detail)
            .await?
            .map_err(wasmtime::Error::msg)?;
        decode_actions(&out)
    }

    /// 本轮清单拉取的进度：已收字节、总字节、总字节是否完整。
    pub async fn fetch_progress(&mut self) -> wasmtime::Result<(u64, u64, bool)> {
        Ok(self
            .bindings
            .radionoise_adapter_logic()
            .call_fetch_progress(&mut self.store)
            .await?)
    }

    /// 设置客户端累计的摘要计数；核心按与上次上报的差值填入 TICK_DIGEST。
    pub fn set_digest_counts(
        &mut self,
        region_x: i32,
        region_z: i32,
        blocks_changed: u64,
        entities: u64,
        fluid_ticks: u64,
        block_ticks: u64,
    ) {
        self.store.data_mut().set_digest_counts(
            region_x,
            region_z,
            (blocks_changed, entities, fluid_ticks, block_ticks),
        );
    }

    /// 设置客户端算出的区域摘要；核心上报区域摘要时读这个值。
    pub fn set_state_hash(&mut self, region_x: i32, region_z: i32, hash: [u8; 32]) {
        self.store
            .data_mut()
            .set_state_hash(region_x, region_z, hash);
    }

    /// 清掉某个区域的摘要；核心下一条摘要会跳过这个区域。
    pub fn clear_state_hash(&mut self, region_x: i32, region_z: i32) {
        self.store.data_mut().clear_state_hash(region_x, region_z);
    }

    /// 把客户端本地区块快照交给本机权威；返回是否收下与要发的帧。
    pub async fn local_chunk(
        &mut self,
        region_x: i32,
        region_z: i32,
        chunk_x: i32,
        chunk_z: i32,
        state: Vec<u8>,
        blob: Vec<u8>,
    ) -> wasmtime::Result<(bool, Vec<Vec<u8>>)> {
        let (accepted, out) = self
            .bindings
            .radionoise_adapter_logic()
            .call_local_chunk(
                &mut self.store,
                region_x,
                region_z,
                chunk_x,
                chunk_z,
                &state,
                &blob,
            )
            .await?
            .map_err(wasmtime::Error::msg)?;
        Ok((accepted, decode_actions(&out)?))
    }

    /// 初始区块快照喂完后调用，立刻落一个检查点；返回是否发出与要发的帧。
    pub async fn local_commit(
        &mut self,
        region_x: i32,
        region_z: i32,
    ) -> wasmtime::Result<(bool, Vec<Vec<u8>>)> {
        let (accepted, out) = self
            .bindings
            .radionoise_adapter_logic()
            .call_local_commit(&mut self.store, region_x, region_z)
            .await?
            .map_err(wasmtime::Error::msg)?;
        Ok((accepted, decode_actions(&out)?))
    }

    /// 本机权威当前接管的区域 epoch；没有接管时返回 `None`。
    pub async fn local_epoch(
        &mut self,
        region_x: i32,
        region_z: i32,
    ) -> wasmtime::Result<Option<u64>> {
        self.bindings
            .radionoise_adapter_logic()
            .call_local_epoch(&mut self.store, region_x, region_z)
            .await
    }

    /// 更新玩家所在区块，用来排序区块快照的拉取顺序。
    pub async fn set_focus(&mut self, x: i32, z: i32) -> wasmtime::Result<()> {
        self.bindings
            .radionoise_adapter_logic()
            .call_set_focus(&mut self.store, x, z)
            .await?;
        Ok(())
    }

    /// 服务端在 HELLO_ACK 里给的能力位。
    pub async fn server_caps(&mut self) -> wasmtime::Result<u32> {
        Ok(self
            .bindings
            .radionoise_adapter_logic()
            .call_server_caps(&mut self.store)
            .await?)
    }

    pub async fn status(&mut self) -> wasmtime::Result<u8> {
        Ok(self
            .bindings
            .radionoise_adapter_logic()
            .call_status(&mut self.store)
            .await?)
    }
}

fn decode_actions(bytes: &[u8]) -> wasmtime::Result<Vec<Vec<u8>>> {
    decode_actions_on(bytes, Channel::Control)
}

fn decode_peer_actions(bytes: &[u8]) -> wasmtime::Result<Vec<Vec<u8>>> {
    decode_actions_on(bytes, Channel::Peer)
}

fn decode_actions_on(bytes: &[u8], channel: Channel) -> wasmtime::Result<Vec<Vec<u8>>> {
    let actions: Vec<Outgoing> =
        postcard::from_bytes(bytes).map_err(|e| wasmtime::Error::msg(e.to_string()))?;
    actions_to_frames(actions, channel)
}

fn action_frame(action: Outgoing) -> wasmtime::Result<(u8, Vec<u8>)> {
    let channel = action.channel;
    let kind = MessageType::from_code(action.kind)
        .ok_or_else(|| wasmtime::Error::msg(format!("未知消息类型 {}", action.kind)))?;
    let frame = Frame {
        kind,
        flags: 0,
        ver: FRAME_VERSION,
        corr_id: action.corr_id,
        payload: action.payload,
    }
    .encode()
    .map_err(|e| wasmtime::Error::msg(e.to_string()))?;
    Ok((channel, frame))
}

fn actions_to_frames(actions: Vec<Outgoing>, channel: Channel) -> wasmtime::Result<Vec<Vec<u8>>> {
    actions
        .into_iter()
        .map(|action| {
            let (got, frame) = action_frame(action)?;
            if got != channel.code() {
                return Err(wasmtime::Error::msg(format!(
                    "期望通道 {}，收到通道 {}",
                    channel.code(),
                    got
                )));
            }
            Ok(frame)
        })
        .collect()
}

fn decode_actions_by_channel(bytes: &[u8]) -> wasmtime::Result<(Vec<Vec<u8>>, Vec<Vec<u8>>)> {
    let actions: Vec<Outgoing> =
        postcard::from_bytes(bytes).map_err(|e| wasmtime::Error::msg(e.to_string()))?;
    let mut control = Vec::new();
    let mut peer = Vec::new();
    for action in actions {
        let (channel, frame) = action_frame(action)?;
        if channel == Channel::Peer.code() {
            peer.push(frame);
        } else {
            control.push(frame);
        }
    }
    Ok((control, peer))
}
