//! C1 对等链路：在一条 C1 连接上完成票据握手，之后按消息收发。

use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use radionoise_core::c1auth::{AuthError, PeerHandshake};
use radionoise_core::host::Host;
use radionoise_core::ticket::SessionKeys;
use radionoise_wire::frame::{Frame, FrameError};
use radionoise_wire::messages::{BlobId, Channel, Message, MessageType, RegionKey, SessionTicket};

use crate::{C1Error, C1Link};

/// 建立对等链路或收发消息失败的原因。
#[derive(Debug)]
pub enum PeerLinkError {
    /// 握手校验失败。
    Auth(AuthError),
    /// C1 压缩层或传输出错。
    C1(C1Error),
    /// 帧头或帧长度不对。
    Frame(FrameError),
    /// 消息载荷解码失败。
    Decode(postcard::Error),
    /// 握手阶段收到了别的消息。
    Unexpected(MessageType),
}

impl std::fmt::Display for PeerLinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auth(error) => write!(f, "对等握手失败：{error}"),
            Self::C1(error) => write!(f, "C1 链路错误：{error}"),
            Self::Frame(error) => write!(f, "帧错误：{error}"),
            Self::Decode(error) => write!(f, "消息解码失败：{error}"),
            Self::Unexpected(kind) => write!(f, "握手阶段收到意外的消息 {kind:?}"),
        }
    }
}

impl std::error::Error for PeerLinkError {}

impl From<AuthError> for PeerLinkError {
    fn from(error: AuthError) -> Self {
        Self::Auth(error)
    }
}

impl From<C1Error> for PeerLinkError {
    fn from(error: C1Error) -> Self {
        Self::C1(error)
    }
}

impl From<FrameError> for PeerLinkError {
    fn from(error: FrameError) -> Self {
        Self::Frame(error)
    }
}

impl From<postcard::Error> for PeerLinkError {
    fn from(error: postcard::Error) -> Self {
        Self::Decode(error)
    }
}

/// 握手只取随机源；时间由调用方按 `now_ms` 传入。
struct LinkHost;

impl Host for LinkHost {
    fn send(&mut self, _channel: Channel, _corr_id: u32, _message: Message) {}

    fn now_ms(&mut self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_millis() as u64)
    }

    fn random(&mut self, out: &mut [u8]) {
        if getrandom::fill(out).is_err() {
            let mut state = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0x9E37_79B9_7F4A_7C15, |elapsed| elapsed.as_nanos() as u64)
                | 1;
            for byte in out.iter_mut() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = (state >> 24) as u8;
            }
        }
    }

    fn state_hash(&mut self, _region: RegionKey) -> Option<[u8; 32]> {
        None
    }

    fn cache_load(&mut self) -> Vec<BlobId> {
        Vec::new()
    }

    fn cache_store(&mut self, _blob: BlobId, _data: &[u8]) {}

    fn cache_remove(&mut self, _blob: BlobId) {}
}

/// 完成对等握手后的 C1 连接。构造时走完 `PEER_HELLO`、`PEER_ACCEPT`、`PEER_CONFIRM`。
pub struct PeerLink<S> {
    link: C1Link<S>,
    handshake: PeerHandshake,
}

impl<S: Read + Write> PeerLink<S> {
    /// 发起方：发 `PEER_HELLO`，等 `PEER_ACCEPT`，回 `PEER_CONFIRM`。
    pub fn connect(
        stream: S,
        keys: SessionKeys,
        ticket: SessionTicket,
        authority_pubkey: [u8; 32],
        now_ms: u64,
    ) -> Result<Self, PeerLinkError> {
        let mut link = C1Link::new(stream)?;
        let mut handshake = PeerHandshake::new(keys, ticket, authority_pubkey)?;
        let mut host = LinkHost;
        let hello = handshake.start(&mut host)?;
        send_message(&mut link, 1, &Message::PeerHello(hello))?;
        loop {
            match recv_message(&mut link)? {
                Message::PeerAccept(accept) => {
                    let confirm = handshake.confirm(&accept, now_ms)?;
                    send_message(&mut link, 2, &Message::PeerConfirm(confirm))?;
                    return Ok(Self { link, handshake });
                }
                other => return Err(PeerLinkError::Unexpected(other.kind())),
            }
        }
    }

    /// 应答方：等 `PEER_HELLO`，回 `PEER_ACCEPT`，等 `PEER_CONFIRM`。同一个 `PEER_HELLO`
    /// 重发时回同一份 `PEER_ACCEPT`。
    pub fn accept(
        stream: S,
        keys: SessionKeys,
        ticket: SessionTicket,
        authority_pubkey: [u8; 32],
        now_ms: u64,
    ) -> Result<Self, PeerLinkError> {
        let mut link = C1Link::new(stream)?;
        let mut handshake = PeerHandshake::new(keys, ticket, authority_pubkey)?;
        let mut host = LinkHost;
        loop {
            match recv_message(&mut link)? {
                Message::PeerHello(hello) => {
                    let accept = handshake.answer(&mut host, &hello, now_ms)?;
                    send_message(&mut link, 1, &Message::PeerAccept(accept))?;
                }
                Message::PeerConfirm(confirm) => {
                    handshake.finish(&confirm)?;
                    return Ok(Self { link, handshake });
                }
                other => return Err(PeerLinkError::Unexpected(other.kind())),
            }
        }
    }

    pub fn is_ready(&self) -> bool {
        self.handshake.is_ready()
    }

    pub fn peer_ticket(&self) -> Option<&SessionTicket> {
        self.handshake.peer_ticket()
    }

    pub fn peer_session_pubkey(&self) -> Option<[u8; 32]> {
        self.handshake.peer_session_pubkey()
    }

    /// 发一条消息，`corr_id` 填 0。
    pub fn send(&mut self, message: &Message) -> Result<(), PeerLinkError> {
        self.send_with_corr(0, message)
    }

    /// 发一条消息并带上 `corr_id`。
    pub fn send_with_corr(&mut self, corr_id: u32, message: &Message) -> Result<(), PeerLinkError> {
        send_message(&mut self.link, corr_id, message)
    }

    /// 收一条消息。
    pub fn recv(&mut self) -> Result<Message, PeerLinkError> {
        recv_message(&mut self.link)
    }

    /// 取出底层连接。
    pub fn into_inner(self) -> S {
        self.link.into_inner()
    }
}

fn send_message<S: Read + Write>(
    link: &mut C1Link<S>,
    corr_id: u32,
    message: &Message,
) -> Result<(), PeerLinkError> {
    let frame = message.to_frame(corr_id)?;
    link.send(&frame.encode()?)?;
    Ok(())
}

fn recv_message<S: Read + Write>(link: &mut C1Link<S>) -> Result<Message, PeerLinkError> {
    let bytes = link.recv()?;
    let frame = Frame::decode(&bytes)?;
    Ok(Message::decode(frame.kind, &frame.payload)?)
}
