//! 客户端宿主的 C1 直连：监听、拨号与按记录收发。
//!
//! 握手用 `PeerLink`；握手完成后取回底层 TCP 流，读、写各一个线程。两个方向都从新的
//! `C1Encoder`/`C1Decoder` 开始，所以一端读消息阻塞时另一端仍能发出去。

use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use radionoise_c1::{C1_MAX_COMPRESSED, C1Decoder, C1Encoder, PeerLink};
use radionoise_core::peer::C1Identity;
use radionoise_core::ticket::SessionKeys;
use radionoise_wire::messages::PlayerId;

/// TCP 建连超时。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// 对等握手的超时。
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// 监听线程的轮询间隔，用来及时响应停止。
const ACCEPT_POLL: Duration = Duration::from_millis(50);

fn hex_player(player: &PlayerId) -> String {
    let mut out = String::with_capacity(32);
    for byte in player.0 {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

struct LinkState {
    generation: u64,
    outbound: Sender<Vec<u8>>,
    connection: TcpStream,
    inbound: bool,
    peer: PlayerId,
}

struct Shared {
    identity: C1Identity,
    inbound: Mutex<VecDeque<Vec<u8>>>,
    link: Mutex<Option<LinkState>>,
    expected: Mutex<Option<PlayerId>>,
    next_generation: AtomicU64,
    connecting: AtomicBool,
    error: Mutex<Option<String>>,
}

impl Shared {
    fn new(identity: C1Identity) -> Self {
        Self {
            identity,
            inbound: Mutex::new(VecDeque::new()),
            link: Mutex::new(None),
            expected: Mutex::new(None),
            next_generation: AtomicU64::new(0),
            connecting: AtomicBool::new(false),
            error: Mutex::new(None),
        }
    }

    fn set_error(&self, message: String) {
        eprintln!("radionoise: C1 {message}");
        *self.error.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(message);
    }

    /// 只接受列表里指定对等方的连接；`None` 时不限。
    fn set_expected(&self, peer: Option<PlayerId>) {
        *self
            .expected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = peer;
    }

    fn peer_allowed(&self, peer: PlayerId) -> bool {
        let expected = self
            .expected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        expected.is_none_or(|wanted| wanted == peer)
    }

    /// 握手完成后接手两个方向的线程。双方同时拨号时只留一条链路：
    /// 玩家 id 较小的一方保留自己的出站连接，较大的一方保留对方的入站连接。
    /// 已有首选方向的链路时忽略另一个方向的连接；同方向的连接直接替换。
    fn install(self: &Arc<Self>, stream: TcpStream, inbound: bool, peer: PlayerId) {
        let prefer_inbound = peer.0 < self.identity.ticket.uuid.0;
        {
            let guard = self
                .link
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = guard.as_ref()
                && existing.inbound == prefer_inbound
                && inbound != prefer_inbound
            {
                drop(guard);
                let _ = stream.shutdown(Shutdown::Both);
                self.connecting.store(false, Ordering::Relaxed);
                return;
            }
        }
        let _ = stream.set_nodelay(true);
        let Ok(mut reader_stream) = stream.try_clone() else {
            self.set_error("clone C1 stream for reading failed".to_string());
            return;
        };
        let Ok(mut writer_stream) = stream.try_clone() else {
            self.set_error("clone C1 stream for writing failed".to_string());
            return;
        };
        let _ = reader_stream.set_read_timeout(None);
        let _ = writer_stream.set_write_timeout(None);
        let Ok(shutdown_handle) = stream.try_clone() else {
            self.set_error("clone C1 stream for shutdown failed".to_string());
            return;
        };

        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        let (outbound, receiver) = mpsc::channel::<Vec<u8>>();
        let old = self
            .link
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replace(LinkState {
                generation,
                outbound,
                connection: shutdown_handle,
                inbound,
                peer,
            });
        if let Some(old) = old {
            let _ = old.connection.shutdown(Shutdown::Both);
        }
        self.connecting.store(false, Ordering::Relaxed);
        *self.error.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;

        let shared = Arc::clone(self);
        thread::spawn(move || {
            let mut decoder = match C1Decoder::new() {
                Ok(decoder) => decoder,
                Err(error) => {
                    shared.set_error(format!("create C1 decoder failed: {error}"));
                    shared.clear_link(generation);
                    return;
                }
            };
            loop {
                let mut header = [0u8; 4];
                if let Err(error) = read_exact(&mut reader_stream, &mut header) {
                    if error.kind() != ErrorKind::UnexpectedEof
                        && error.kind() != ErrorKind::ConnectionReset
                    {
                        shared.set_error(format!("read C1 record header failed: {error}"));
                    }
                    break;
                }
                let length = u32::from_le_bytes(header) as usize;
                if length == 0 || length > C1_MAX_COMPRESSED {
                    shared.set_error(format!("bad C1 record length {length}"));
                    break;
                }
                let mut record = vec![0u8; 4 + length];
                record[..4].copy_from_slice(&header);
                if let Err(error) = read_exact(&mut reader_stream, &mut record[4..]) {
                    if error.kind() != ErrorKind::UnexpectedEof
                        && error.kind() != ErrorKind::ConnectionReset
                    {
                        shared.set_error(format!("read C1 record body failed: {error}"));
                    }
                    break;
                }
                match decoder.decode(&record) {
                    Ok(frames) => {
                        let mut inbound = shared
                            .inbound
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        inbound.extend(frames);
                    }
                    Err(error) => {
                        shared.set_error(format!("decode C1 record failed: {error}"));
                        break;
                    }
                }
            }
            shared.clear_link(generation);
        });

        let shared = Arc::clone(self);
        thread::spawn(move || {
            let mut encoder = match C1Encoder::new() {
                Ok(encoder) => encoder,
                Err(error) => {
                    shared.set_error(format!("create C1 encoder failed: {error}"));
                    shared.clear_link(generation);
                    return;
                }
            };
            while let Ok(frame) = receiver.recv() {
                let record = match encoder.encode(&frame) {
                    Ok(record) => record,
                    Err(error) => {
                        shared.set_error(format!("encode C1 record failed: {error}"));
                        break;
                    }
                };
                if let Err(error) = writer_stream.write_all(&record) {
                    shared.set_error(format!("write C1 record failed: {error}"));
                    break;
                }
            }
            shared.clear_link(generation);
        });
    }

    fn clear_link(&self, generation: u64) {
        let mut guard = self
            .link
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.as_ref().is_some_and(|link| link.generation == generation) {
            if let Some(link) = guard.take() {
                let _ = link.connection.shutdown(Shutdown::Both);
            }
        }
    }

    fn close_link(&self) {
        let old = self
            .link
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(old) = old {
            let _ = old.connection.shutdown(Shutdown::Both);
        }
    }

    fn send(&self, frame: Vec<u8>) -> Result<bool, String> {
        let guard = self
            .link
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(link) = guard.as_ref() else {
            return Ok(false);
        };
        link.outbound
            .send(frame)
            .map(|_| true)
            .map_err(|_| "C1 link is closed".to_string())
    }

    fn connected(&self) -> bool {
        self.link
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }
}

fn read_exact(stream: &mut TcpStream, mut buffer: &mut [u8]) -> std::io::Result<()> {
    while !buffer.is_empty() {
        match stream.read(buffer) {
            Ok(0) => return Err(std::io::Error::new(ErrorKind::UnexpectedEof, "C1 link closed")),
            Ok(read) => buffer = &mut buffer[read..],
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

struct Listener {
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    endpoints: Vec<String>,
}

/// 一个会话的 C1 连接：最多一条活动链路，另可挂一个监听端点。
pub struct C1Manager {
    shared: Arc<Shared>,
    listener: Option<Listener>,
}

impl C1Manager {
    /// 只拨号、不监听时用。
    pub fn new(identity: C1Identity) -> Self {
        Self {
            shared: Arc::new(Shared::new(identity)),
            listener: None,
        }
    }

    /// 在 0.0.0.0 的随机端口监听，返回 [Manager] 与本机可上报的候选地址。
    pub fn listen(identity: C1Identity) -> Result<Self, String> {
        let listener = TcpListener::bind("0.0.0.0:0")
            .map_err(|error| format!("bind C1 listener failed: {error}"))?;
        let port = listener
            .local_addr()
            .map_err(|error| format!("read C1 listener address failed: {error}"))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|error| format!("set C1 listener nonblocking failed: {error}"))?;
        let endpoints = local_endpoints(port);
        let shared = Arc::new(Shared::new(identity));
        let stop = Arc::new(AtomicBool::new(false));
        let accept_stop = Arc::clone(&stop);
        let accept_shared = Arc::clone(&shared);
        let handle = thread::spawn(move || {
            while !accept_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let shared = Arc::clone(&accept_shared);
                        thread::spawn(move || accept_connection(shared, stream));
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(ACCEPT_POLL);
                    }
                    Err(error) => {
                        accept_shared.set_error(format!("accept C1 connection failed: {error}"));
                        break;
                    }
                }
            }
        });
        Ok(Self {
            shared,
            listener: Some(Listener {
                stop,
                handle: Some(handle),
                endpoints,
            }),
        })
    }

    pub fn listening(&self) -> bool {
        self.listener.is_some()
    }

    pub fn endpoints(&self) -> Vec<String> {
        self.listener
            .as_ref()
            .map(|listener| listener.endpoints.clone())
            .unwrap_or_default()
    }

    pub fn connected(&self) -> bool {
        self.shared.connected()
    }

    /// 发起一次拨号；已在连接或已连上时返回 false。
    pub fn connect(&mut self, endpoint: &str) -> Result<bool, String> {
        let target = endpoint.trim();
        if target.is_empty() {
            return Err("C1 endpoint is empty".to_string());
        }
        if self.shared.connected() {
            return Ok(false);
        }
        if self
            .shared
            .connecting
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return Ok(false);
        }
        let shared = Arc::clone(&self.shared);
        let target = target.to_string();
        thread::spawn(move || {
            let stream = match open_stream(&target) {
                Ok(stream) => stream,
                Err(error) => {
                    shared.connecting.store(false, Ordering::Relaxed);
                    shared.set_error(error);
                    return;
                }
            };
            let identity = &shared.identity;
            let keys = SessionKeys::from_seed(identity.seed);
            match PeerLink::connect(
                stream,
                keys,
                identity.ticket.clone(),
                identity.authority_pubkey,
                now_ms(),
            ) {
                Ok(link) => {
                    let peer = link.peer_ticket().map(|ticket| ticket.uuid);
                    let stream = link.into_inner();
                    match peer {
                        Some(peer) if shared.peer_allowed(peer) => {
                            shared.install(stream, false, peer);
                        }
                        Some(peer) => {
                            shared.connecting.store(false, Ordering::Relaxed);
                            shared.set_error(format!(
                                "C1 peer {} is not the expected one",
                                hex_player(&peer)
                            ));
                            let _ = stream.shutdown(Shutdown::Both);
                        }
                        None => {
                            shared.connecting.store(false, Ordering::Relaxed);
                            shared.set_error("C1 handshake returned no peer ticket".to_string());
                            let _ = stream.shutdown(Shutdown::Both);
                        }
                    }
                }
                Err(error) => {
                    shared.connecting.store(false, Ordering::Relaxed);
                    shared.set_error(format!("peer handshake failed: {error}"));
                }
            }
        });
        Ok(true)
    }

    pub fn send_frame(&mut self, frame: Vec<u8>) -> Result<bool, String> {
        self.shared.send(frame)
    }

    /// 取出读线程收到、还没交给核心的完整帧（含长度前缀）。
    pub fn take_frames(&mut self) -> Vec<Vec<u8>> {
        let mut inbound = self
            .shared
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inbound.drain(..).collect()
    }

    /// 只接受这个玩家的连接；`None` 时不限。
    pub fn set_expected(&self, peer: Option<PlayerId>) {
        self.shared.set_expected(peer);
    }

    /// 当前链路是否由对方拨入；没有链路时为 `None`。
    pub fn link_inbound(&self) -> Option<bool> {
        self.shared
            .link
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|link| link.inbound)
    }

    /// 当前链路的对端玩家；没有链路时为 `None`。
    pub fn link_peer(&self) -> Option<PlayerId> {
        self.shared
            .link
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|link| link.peer)
    }

    pub fn status(&self) -> u8 {
        let mut status = 0u8;
        if self.listening() {
            status |= 1;
        }
        if self.shared.connected() {
            status |= 2;
        }
        status
    }

    pub fn last_error(&self) -> Option<String> {
        self.shared
            .error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn stop(&mut self) {
        if let Some(mut listener) = self.listener.take() {
            listener.stop.store(true, Ordering::Relaxed);
            if let Some(handle) = listener.handle.take() {
                let _ = handle.join();
            }
        }
        self.shared.close_link();
    }
}

impl Drop for C1Manager {
    fn drop(&mut self) {
        if let Some(mut listener) = self.listener.take() {
            listener.stop.store(true, Ordering::Relaxed);
            if let Some(handle) = listener.handle.take() {
                let _ = handle.join();
            }
        }
        self.shared.close_link();
    }
}

fn accept_connection(shared: Arc<Shared>, stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
    let identity = &shared.identity;
    let keys = SessionKeys::from_seed(identity.seed);
    match PeerLink::accept(
        stream,
        keys,
        identity.ticket.clone(),
        identity.authority_pubkey,
        now_ms(),
    ) {
        Ok(link) => {
            let peer = link.peer_ticket().map(|ticket| ticket.uuid);
            let stream = link.into_inner();
            let _ = stream.set_read_timeout(None);
            let _ = stream.set_write_timeout(None);
            match peer {
                Some(peer) if shared.peer_allowed(peer) => shared.install(stream, true, peer),
                Some(peer) => {
                    shared.set_error(format!(
                        "C1 incoming peer {} is not the expected one",
                        hex_player(&peer)
                    ));
                    let _ = stream.shutdown(Shutdown::Both);
                }
                None => {
                    shared.set_error("C1 handshake returned no peer ticket".to_string());
                    let _ = stream.shutdown(Shutdown::Both);
                }
            }
        }
        Err(error) => shared.set_error(format!("accept peer handshake failed: {error}")),
    }
}

fn open_stream(endpoint: &str) -> Result<TcpStream, String> {
    let addrs: Vec<SocketAddr> = endpoint
        .to_socket_addrs()
        .map_err(|error| format!("resolve {endpoint} failed: {error}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("{endpoint} resolved to no address"));
    }
    let mut last = String::new();
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
                let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
                return Ok(stream);
            }
            Err(error) => last = format!("{addr}: {error}"),
        }
    }
    Err(format!("connect {endpoint} failed: {last}"))
}

/// 本机可上报的候选地址：回环地址加默认路由网卡的 IPv4。
fn local_endpoints(port: u16) -> Vec<String> {
    let mut endpoints = vec![format!("127.0.0.1:{port}")];
    if let Ok(socket) = UdpSocket::bind("0.0.0.0:0") {
        if socket.connect("8.8.8.8:80").is_ok() {
            if let Ok(address) = socket.local_addr() {
                let ip = address.ip();
                if !ip.is_loopback() && !ip.is_unspecified() {
                    let endpoint = format!("{ip}:{port}");
                    if !endpoints.contains(&endpoint) {
                        endpoints.push(endpoint);
                    }
                }
            }
        }
    }
    endpoints
}

#[cfg(test)]
mod tests {
    use super::*;
    use radionoise_core::ticket::sign_ticket;
    use radionoise_wire::messages::{CapabilityBitmap, RoomId, SessionTicket, Signature};

    fn identity(seed: [u8; 32], uuid: PlayerId, authority_seed: [u8; 32], now: u64) -> C1Identity {
        let keys = SessionKeys::from_seed(seed);
        let authority = SessionKeys::from_seed(authority_seed);
        let mut ticket = SessionTicket {
            uuid,
            room_id: RoomId([3; 16]),
            epoch: 1,
            session_pubkey: keys.public_key(),
            expires_at: now as i64 + 60_000,
            caps: CapabilityBitmap::HOST,
            sig: Signature([0; 64]),
        };
        sign_ticket(&authority, &mut ticket);
        C1Identity {
            seed,
            ticket,
            authority_pubkey: authority.public_key(),
        }
    }

    fn loopback(manager: &C1Manager) -> String {
        manager
            .endpoints()
            .into_iter()
            .find(|endpoint| endpoint.starts_with("127.0.0.1:"))
            .expect("loopback endpoint")
    }

    fn wait_until(mut ready: impl FnMut() -> bool, millis: u64) -> bool {
        for _ in 0..millis / 20 {
            if ready() {
                return true;
            }
            thread::sleep(Duration::from_millis(20));
        }
        ready()
    }

    fn wait_frame(manager: &mut C1Manager, millis: u64) -> Option<Vec<u8>> {
        for _ in 0..millis / 20 {
            let frames = manager.take_frames();
            if let Some(frame) = frames.into_iter().next() {
                return Some(frame);
            }
            thread::sleep(Duration::from_millis(20));
        }
        None
    }

    #[test]
    fn simultaneous_dials_keep_the_smallers_outbound_link() {
        let authority = [0x11; 32];
        let now = now_ms();
        let a_id = PlayerId([1; 16]);
        let b_id = PlayerId([2; 16]);
        let mut a = C1Manager::listen(identity([0xa1; 32], a_id, authority, now)).unwrap();
        let mut b = C1Manager::listen(identity([0xb2; 32], b_id, authority, now)).unwrap();
        let a_endpoint = loopback(&a);
        let b_endpoint = loopback(&b);
        assert_eq!(a.connect(&b_endpoint), Ok(true));
        assert_eq!(b.connect(&a_endpoint), Ok(true));
        assert!(
            wait_until(|| a.connected() && b.connected(), 5_000),
            "simultaneous dial did not connect: {:?} / {:?}",
            a.last_error(),
            b.last_error()
        );
        assert_eq!(a.link_inbound(), Some(false));
        assert_eq!(b.link_inbound(), Some(true));
        assert_eq!(a.link_peer(), Some(b_id));
        assert_eq!(b.link_peer(), Some(a_id));

        assert_eq!(a.send_frame(vec![1, 2, 3]), Ok(true));
        assert_eq!(b.send_frame(vec![4, 5]), Ok(true));
        assert_eq!(wait_frame(&mut b, 2_000), Some(vec![1, 2, 3]));
        assert_eq!(wait_frame(&mut a, 2_000), Some(vec![4, 5]));

        // 收尾后仍保持同一条链路，方向不来回换。
        thread::sleep(Duration::from_millis(200));
        assert!(a.connected() && b.connected());
        assert_eq!(a.link_inbound(), Some(false));
        assert_eq!(b.link_inbound(), Some(true));
    }

    #[test]
    fn larger_side_dials_when_the_smaller_cannot_reach_it() {
        let authority = [0x11; 32];
        let now = now_ms();
        let a_id = PlayerId([1; 16]);
        let b_id = PlayerId([2; 16]);
        let mut a = C1Manager::listen(identity([0xa1; 32], a_id, authority, now)).unwrap();
        let mut b = C1Manager::listen(identity([0xb2; 32], b_id, authority, now)).unwrap();
        a.set_expected(Some(b_id));
        b.set_expected(Some(a_id));
        // 较小的 A 拨一个没人监听的端口，模拟它的出站被挡。
        let dead = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_endpoint = dead.local_addr().unwrap().to_string();
        drop(dead);
        assert_eq!(a.connect(&dead_endpoint), Ok(true));
        assert_eq!(b.connect(&loopback(&a)), Ok(true));
        assert!(
            wait_until(|| a.connected() && b.connected(), 5_000),
            "fallback dial did not connect: {:?} / {:?}",
            a.last_error(),
            b.last_error()
        );
        // 链路是较大的 B 的出站连接：A 收下入站，B 保留出站。
        assert_eq!(a.link_inbound(), Some(true));
        assert_eq!(b.link_inbound(), Some(false));
        assert_eq!(a.link_peer(), Some(b_id));
        assert_eq!(b.link_peer(), Some(a_id));
        assert_eq!(a.send_frame(vec![9]), Ok(true));
        assert_eq!(wait_frame(&mut b, 2_000), Some(vec![9]));
    }

    #[test]
    fn incoming_peers_outside_the_expected_one_are_rejected() {
        let authority = [0x11; 32];
        let now = now_ms();
        let a_id = PlayerId([1; 16]);
        let b_id = PlayerId([2; 16]);
        let other = PlayerId([3; 16]);
        let mut a = C1Manager::listen(identity([0xa1; 32], a_id, authority, now)).unwrap();
        let mut b = C1Manager::listen(identity([0xb2; 32], b_id, authority, now)).unwrap();
        a.set_expected(Some(other));
        let a_endpoint = loopback(&a);
        assert_eq!(b.connect(&a_endpoint), Ok(true));
        assert!(
            wait_until(
                || !a.connected() && !b.connected() && a.last_error().is_some(),
                5_000
            ),
            "unexpected peer was not rejected: {:?} / {:?}",
            a.last_error(),
            b.last_error()
        );
        a.set_expected(Some(b_id));
        assert_eq!(b.connect(&a_endpoint), Ok(true));
        assert!(
            wait_until(|| a.connected() && b.connected(), 5_000),
            "expected peer was not accepted: {:?} / {:?}",
            a.last_error(),
            b.last_error()
        );
        assert_eq!(a.link_peer(), Some(b_id));
    }
}
