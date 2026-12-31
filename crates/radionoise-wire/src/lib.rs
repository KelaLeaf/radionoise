//! 线协议：帧格式、版本四件套、P1 的消息类型。
#![allow(clippy::module_name_repetitions)]

pub mod checkpoint;
pub mod chunking;
pub mod compress;
pub mod digest;
pub mod frame;
pub mod messages;
pub mod patch;

use serde::{Deserialize, Serialize};

/// 帧与消息结构版本。主版本不同直接拒连。
pub const PROTOCOL_VERSION: u16 = 1;
/// 逻辑插件能调用的宿主接口版本。
pub const HOST_API_VERSION: u32 = 0;
/// 清单与 blob 结构版本。
pub const CONTENT_SCHEMA_VERSION: u16 = 1;
/// 帧头里的格式版本。
pub const FRAME_VERSION: u8 = 1;

/// 版本四件套。`world_format_version` 由内核报告，不是常量。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Versions {
    pub protocol_version: u16,
    pub host_api_version: u32,
    pub content_schema_version: u16,
    pub world_format_version: u64,
}

impl Versions {
    pub const fn current(world_format_version: u64) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            host_api_version: HOST_API_VERSION,
            content_schema_version: CONTENT_SCHEMA_VERSION,
            world_format_version,
        }
    }
}
