//! 分布式核心。宿主接口与状态机不依赖目标平台；WASM 组件入口只在 wasm 目标下编译。
pub mod authority;
pub mod c1auth;
pub mod cache;
pub mod claims;
pub mod discovery;
pub mod framing;
pub mod handover;
pub mod host;
pub mod local;
pub mod logic;
pub mod mock;
pub mod peer;
pub mod state;
pub mod ticket;
pub mod wal;

pub use authority::{
    AuthorityConfig, AuthorityCore, AuthorityError, AuthoritySnapshotError, AuthorityState,
    KnownMissing, MissingRegion,
};
pub use cache::{CacheError, ContentCache};
pub use claims::RegionClaims;
pub use handover::{Adopted, HandoverBook, MAX_CATCHUP_TICKS};
pub use logic::{LogicConfig, Outgoing};
pub use local::{
    DriveReport, LocalAuthority, LocalOwner, RollbackReport, RollbackTarget, VerdictOutcome,
};
pub use peer::{CoreError, PeerConfig, PeerCore, PeerState};
pub use state::{
    CheckpointGraph, DEFAULT_CHECKPOINT_INTERVAL, Pruned, RegionOwner, RegionState,
    RetentionPolicy, StateError,
};
pub use wal::{HostWal, WalError, WalLog, WalRecord, WalSummary};

#[cfg(all(target_family = "wasm", feature = "guest"))]
mod guest;
