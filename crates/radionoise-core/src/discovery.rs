//! 对等发现目录。
//!
//! 同一权威下的加入方把 C1 候选地址报进来，权威按玩家保存并回给其他人。目录只管收集、
//! 校验与过期，拨号与握手不在这里。

use radionoise_wire::messages::{CapabilityBitmap, PeerEntry, PlayerId, RegionKey};

/// 一次上报后多久没有消息就认为该玩家已离去。
pub const PEER_TTL_MS: u64 = 30_000;
/// 一个玩家最多保留的候选地址数。
pub const MAX_ENDPOINTS: usize = 8;
/// 一次列表最多返回的对等方数。
pub const MAX_PEERS: usize = 64;
/// 单个候选地址的最大长度。
pub const MAX_ENDPOINT_LEN: usize = 128;
/// 主机名部分的最大长度。
const MAX_HOST_LEN: usize = 253;

struct PeerRecord {
    player: PlayerId,
    endpoints: Vec<String>,
    regions: Vec<RegionKey>,
    caps: CapabilityBitmap,
    session_pubkey: [u8; 32],
    long_term_pubkey: Option<[u8; 32]>,
    seen_at: u64,
}

/// 同一权威下的对等方目录。权威每个进程保留一份，不随单个玩家的会话创建或销毁。
pub struct PeerDirectory {
    peers: Vec<PeerRecord>,
}

impl Default for PeerDirectory {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerDirectory {
    pub const fn new() -> Self {
        Self { peers: Vec::new() }
    }

    /// 记下或更新一个玩家的候选地址与会话信息，返回通过校验的地址。
    /// 地址全部不合法或为空时把该玩家移出目录。
    pub fn announce(
        &mut self,
        player: PlayerId,
        endpoints: &[String],
        regions: Vec<RegionKey>,
        caps: CapabilityBitmap,
        session_pubkey: [u8; 32],
        now_ms: u64,
    ) -> Vec<String> {
        let endpoints = normalize_endpoints(endpoints);
        if endpoints.is_empty() {
            self.remove(player);
            return endpoints;
        }
        let record = PeerRecord {
            player,
            endpoints: endpoints.clone(),
            regions: normalized_regions(regions),
            caps,
            session_pubkey,
            long_term_pubkey: None,
            seen_at: now_ms,
        };
        match self.peers.iter_mut().find(|peer| peer.player == player) {
            Some(existing) => *existing = record,
            None => self.peers.push(record),
        }
        endpoints
    }

    /// 已在目录里的玩家发来其他消息时调用：刷新时间，更新区域和能力，保留已上报的地址。
    pub fn refresh(
        &mut self,
        player: PlayerId,
        regions: Vec<RegionKey>,
        caps: CapabilityBitmap,
        session_pubkey: [u8; 32],
        now_ms: u64,
    ) {
        let Some(record) = self.peers.iter_mut().find(|peer| peer.player == player) else {
            return;
        };
        record.regions = normalized_regions(regions);
        record.caps = caps;
        record.session_pubkey = session_pubkey;
        record.seen_at = now_ms;
    }

    /// 请求方能拨号的其他玩家，按玩家 id 排序。过期的记录先清掉。
    pub fn list(&mut self, requester: PlayerId, now_ms: u64) -> Vec<PeerEntry> {
        self.peers
            .retain(|peer| now_ms.saturating_sub(peer.seen_at) < PEER_TTL_MS);
        let mut entries: Vec<PeerEntry> = self
            .peers
            .iter()
            .filter(|peer| peer.player != requester)
            .map(|peer| PeerEntry {
                player: peer.player,
                endpoints: peer.endpoints.clone(),
                regions: peer.regions.clone(),
                caps: peer.caps,
                session_pubkey: peer.session_pubkey,
                long_term_pubkey: peer.long_term_pubkey,
            })
            .collect();
        entries.sort_by_key(|entry| entry.player.0);
        entries.truncate(MAX_PEERS);
        entries
    }

    /// 记下玩家当前连接的长期身份公钥；目录里没有该玩家时什么也不做。
    pub fn set_identity(&mut self, player: PlayerId, pubkey: Option<[u8; 32]>) {
        if let Some(record) = self.peers.iter_mut().find(|peer| peer.player == player) {
            record.long_term_pubkey = pubkey;
        }
    }

    pub fn remove(&mut self, player: PlayerId) {
        self.peers.retain(|peer| peer.player != player);
    }

    /// 某个玩家当前在目录里的地址；不在目录里时为空。
    pub fn endpoints(&self, player: PlayerId) -> Vec<String> {
        self.peers
            .iter()
            .find(|peer| peer.player == player)
            .map(|peer| peer.endpoints.clone())
            .unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }
}

fn normalized_regions(mut regions: Vec<RegionKey>) -> Vec<RegionKey> {
    regions.sort_by_key(|region| (region.x, region.z));
    regions.dedup();
    regions
}

fn normalize_endpoints(endpoints: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in endpoints {
        let Some(endpoint) = normalize_endpoint(raw) else {
            continue;
        };
        if out.contains(&endpoint) {
            continue;
        }
        out.push(endpoint);
        if out.len() >= MAX_ENDPOINTS {
            break;
        }
    }
    out
}

/// 候选地址写成 `host:port`。主机可以是域名、IPv4 或方括号包住的 IPv6，端口 1–65535。
/// 域名统一小写。
pub fn normalize_endpoint(raw: &str) -> Option<String> {
    let text = raw.trim();
    if text.is_empty()
        || text.len() > MAX_ENDPOINT_LEN
        || text
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return None;
    }
    let (host, port) = text.rsplit_once(':')?;
    if host.is_empty() || port.is_empty() || port.len() > 5 {
        return None;
    }
    if !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    if port == 0 {
        return None;
    }
    if let Some(inner) = host.strip_prefix('[') {
        let inner = inner.strip_suffix(']')?;
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        return Some(format!("[{inner}]:{port}"));
    }
    if host.len() > MAX_HOST_LEN
        || host.starts_with('.')
        || host.ends_with('.')
        || host.starts_with('-')
        || host.ends_with('-')
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-')
    {
        return None;
    }
    Some(format!("{}:{port}", host.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: PlayerId = PlayerId([1; 16]);
    const B: PlayerId = PlayerId([2; 16]);
    const C: PlayerId = PlayerId([3; 16]);

    fn region(x: i32, z: i32) -> RegionKey {
        RegionKey { x, z }
    }

    fn announce(
        directory: &mut PeerDirectory,
        player: PlayerId,
        endpoints: &[&str],
        regions: Vec<RegionKey>,
        now: u64,
    ) {
        let endpoints: Vec<String> = endpoints.iter().map(|item| (*item).to_string()).collect();
        directory.announce(
            player,
            &endpoints,
            regions,
            CapabilityBitmap::HOST,
            [player.0[0]; 32],
            now,
        );
    }

    #[test]
    fn lists_the_other_peers_sorted_by_player() {
        let mut directory = PeerDirectory::new();
        announce(&mut directory, B, &["10.0.0.2:25570"], vec![region(2, 0)], 1_000);
        announce(&mut directory, A, &["10.0.0.1:25570"], vec![region(0, 0)], 1_000);
        announce(&mut directory, C, &["10.0.0.3:25570"], vec![], 1_000);

        let listed = directory.list(B, 1_000);
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].player, A);
        assert_eq!(listed[1].player, C);
        assert_eq!(listed[0].endpoints, vec!["10.0.0.1:25570".to_string()]);
        assert_eq!(listed[0].regions, vec![region(0, 0)]);
        assert_eq!(listed[0].caps, CapabilityBitmap::HOST);
        assert_eq!(listed[0].session_pubkey, [1; 32]);
    }

    #[test]
    fn set_identity_shows_up_in_the_peer_list() {
        let mut directory = PeerDirectory::new();
        announce(&mut directory, A, &["10.0.0.1:25570"], vec![], 1_000);
        announce(&mut directory, B, &["10.0.0.2:25570"], vec![], 1_000);
        assert_eq!(
            directory.list(B, 1_000)[0].long_term_pubkey,
            None
        );
        directory.set_identity(A, Some([9; 32]));
        let listed = directory.list(B, 1_000);
        assert_eq!(listed[0].player, A);
        assert_eq!(listed[0].long_term_pubkey, Some([9; 32]));
        directory.set_identity(A, None);
        assert_eq!(directory.list(B, 1_000)[0].long_term_pubkey, None);
        directory.set_identity(PlayerId([9; 16]), Some([8; 32]));
        assert!(directory.list(B, 1_000).iter().all(|entry| entry.long_term_pubkey != Some([8; 32])));
    }

    #[test]
    fn stale_peers_drop_out_and_refresh_keeps_endpoints() {
        let mut directory = PeerDirectory::new();
        announce(&mut directory, A, &["10.0.0.1:25570"], vec![], 1_000);
        announce(&mut directory, B, &["10.0.0.2:25570"], vec![], 1_000);

        directory.refresh(B, vec![region(1, 1)], CapabilityBitmap::SEED, [9; 32], 20_000);
        let listed = directory.list(A, 32_000);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].player, B);
        assert_eq!(listed[0].endpoints, vec!["10.0.0.2:25570".to_string()]);
        assert_eq!(listed[0].regions, vec![region(1, 1)]);

        // A 超过 TTL 被清掉，刷新过时间的 B 还在。
        assert!(directory.list(B, 32_000).is_empty());
        assert_eq!(directory.len(), 1);
    }

    #[test]
    fn an_empty_announce_removes_the_player() {
        let mut directory = PeerDirectory::new();
        announce(&mut directory, A, &["10.0.0.1:25570"], vec![], 1_000);
        announce(&mut directory, B, &["10.0.0.2:25570"], vec![], 1_000);

        let kept = directory.announce(A, &[], vec![], CapabilityBitmap::NONE, [0; 32], 2_000);
        assert!(kept.is_empty());
        assert_eq!(directory.len(), 1);
        let listed = directory.list(B, 2_000);
        assert!(listed.is_empty());

        directory.remove(B);
        assert!(directory.is_empty());
    }

    #[test]
    fn invalid_endpoints_are_dropped_and_duplicates_collapse() {
        let mut directory = PeerDirectory::new();
        let endpoints = vec![
            " 10.0.0.1:25570 ".to_string(),
            "10.0.0.1:25570".to_string(),
            "LOCALHOST:25570".to_string(),
            "[::1]:25570".to_string(),
            "10.0.0.1".to_string(),
            "10.0.0.1:0".to_string(),
            "10.0.0.1:70000".to_string(),
            "10.0.0.1:http".to_string(),
            "bad host:25570".to_string(),
            "[::1]:25570".to_string(),
        ];
        let kept = directory.announce(
            A,
            &endpoints,
            vec![region(0, 0)],
            CapabilityBitmap::HOST,
            [1; 32],
            1_000,
        );
        assert_eq!(
            kept,
            vec![
                "10.0.0.1:25570".to_string(),
                "localhost:25570".to_string(),
                "[::1]:25570".to_string()
            ]
        );
        assert_eq!(
            normalize_endpoint("10.0.0.1:080"),
            Some("10.0.0.1:80".to_string())
        );
        assert_eq!(normalize_endpoint("Example.COM:80"), Some("example.com:80".to_string()));
        assert_eq!(normalize_endpoint("example..com:80"), Some("example..com:80".to_string()));
        assert_eq!(normalize_endpoint(":80"), None);
        assert_eq!(normalize_endpoint("[fe80::1%25eth0]:80"), None);
    }

    #[test]
    fn endpoint_count_and_peer_count_are_capped() {
        let mut directory = PeerDirectory::new();
        let many: Vec<String> = (0..12).map(|index| format!("10.0.0.1:{}", 25570 + index)).collect();
        let kept = directory.announce(
            A,
            &many,
            vec![],
            CapabilityBitmap::HOST,
            [1; 32],
            1_000,
        );
        assert_eq!(kept.len(), MAX_ENDPOINTS);

        for index in 0..(MAX_PEERS + 4) {
            let mut id = [0u8; 16];
            id[0] = 1;
            id[8..12].copy_from_slice(&(index as u32).to_le_bytes());
            announce(
                &mut directory,
                PlayerId(id),
                &[&format!("10.0.0.2:{}", 30000 + index)],
                vec![],
                1_000,
            );
        }
        // list 不含请求方，最多返回 MAX_PEERS 条。
        let listed = directory.list(B, 1_000);
        assert_eq!(listed.len(), MAX_PEERS);
    }

    #[test]
    fn regions_are_sorted_and_deduplicated() {
        let mut directory = PeerDirectory::new();
        announce(
            &mut directory,
            A,
            &["10.0.0.1:25570"],
            vec![region(2, 0), region(0, 1), region(2, 0), region(0, 0)],
            1_000,
        );
        let listed = directory.list(B, 1_000);
        assert_eq!(
            listed[0].regions,
            vec![region(0, 0), region(0, 1), region(2, 0)]
        );
    }
}
