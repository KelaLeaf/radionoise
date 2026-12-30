//! 组件导出用的逻辑类型：配置与出站消息。
use serde::{Deserialize, Serialize};

use crate::authority::AuthorityConfig;
use crate::peer::PeerConfig;

/// 一条要发出去的帧。`payload` 是 postcard 编码的消息体。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outgoing {
    pub channel: u8,
    pub corr_id: u32,
    pub kind: u16,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum LogicConfig {
    Peer(PeerConfig),
    Authority(AuthorityConfig),
}
