//! 客户端宿主会话：一个组件实例 + 一条逻辑（加入方或权威演示）。
//! 网线之外只差一层 FFI；帧的进出与插件走同一条 `Frame` 编解码。

use super::*;

use radionoise_core::handover::Adopted;
use radionoise_wire::FRAME_VERSION;
use radionoise_wire::frame::Frame;
use radionoise_wire::messages::{BlobId, Channel, Message, MessageType};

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
}

impl Session {
    pub async fn open(
        wasm: &str,
        role: Role,
        cache_dir: Option<&Path>,
    ) -> wasmtime::Result<Self> {
        let engine = Engine::default();
        let component = Component::from_file(&engine, Path::new(wasm))?;
        let mut linker = Linker::new(&engine);
        wasmtime_wasi::p3::add_to_linker(&mut linker)?;
        Core::add_to_linker::<_, HasSelf<_>>(&mut linker, |state: &mut Host| state)?;

        let (caps, config) = match role {
            Role::Peer => (
                caps(true),
                LogicConfig::Peer(peer_config()),
            ),
            Role::Authority => (
                caps(false),
                LogicConfig::Authority(demo_authority_config()),
            ),
        };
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
        if frame.kind == MessageType::ManifestResp
            && let Ok(Message::ManifestResp(resp)) = frame.message()
        {
            self.assets = resp.assets.iter().map(|entry| entry.blob).collect();
        }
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
        decode_actions(&out)
    }

    pub async fn tick(&mut self) -> wasmtime::Result<Vec<Vec<u8>>> {
        let out = self
            .bindings
            .radionoise_adapter_logic()
            .call_tick(&mut self.store)
            .await?
            .map_err(wasmtime::Error::msg)?;
        decode_actions(&out)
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

fn actions_to_frames(actions: Vec<Outgoing>, channel: Channel) -> wasmtime::Result<Vec<Vec<u8>>> {
    actions
        .into_iter()
        .map(|action| {
            if action.channel != channel.code() {
                return Err(wasmtime::Error::msg(format!(
                    "期望通道 {}，收到通道 {}",
                    channel.code(),
                    action.channel
                )));
            }
            let kind = MessageType::from_code(action.kind).ok_or_else(|| {
                wasmtime::Error::msg(format!("未知消息类型 {}", action.kind))
            })?;
            Frame {
                kind,
                flags: 0,
                ver: FRAME_VERSION,
                corr_id: action.corr_id,
                payload: action.payload,
            }
            .encode()
            .map_err(|e| wasmtime::Error::msg(e.to_string()))
        })
        .collect()
}
