//! 区域归属表：同一区域同一时刻只有一个有效 owner，epoch 保留给后续授予。

use serde::{Deserialize, Serialize};

use radionoise_wire::messages::{Lease, PlayerId, RegionKey};

/// 归属表落盘格式的版本。
const CLAIMS_VERSION: u8 = 1;

#[derive(Clone, Copy, Serialize, Deserialize)]
struct RegionClaim {
    region: RegionKey,
    owner: PlayerId,
    epoch: u64,
    expires_at: i64,
}

/// 区域归属表。区域过期后自动算空闲，epoch 一直保留。
#[derive(Default)]
pub struct RegionClaims {
    claims: Vec<RegionClaim>,
}

impl RegionClaims {
    pub const fn new() -> Self {
        Self { claims: Vec::new() }
    }

    /// 登记已经授予的租约。同一个 owner 重复登记会把到期时间往后推；epoch 比表里更大的租约
    /// 可以接管同一区域（崩溃后表里可能是旧值、玩家快照里是更晚的授予）；epoch 不大于表里的
    /// 对方且对方未过期时返回 `false`。
    pub fn adopt(&mut self, lease: &Lease, now_ms: i64) -> bool {
        if let Some(claim) = self
            .claims
            .iter_mut()
            .find(|claim| claim.region == lease.region)
        {
            if claim.owner == lease.owner_uuid {
                claim.epoch = claim.epoch.max(lease.epoch);
                claim.expires_at = claim.expires_at.max(lease.expires_at);
                return true;
            }
            if lease.epoch > claim.epoch {
                claim.owner = lease.owner_uuid;
                claim.epoch = lease.epoch;
                claim.expires_at = lease.expires_at;
                return true;
            }
            if claim.expires_at > now_ms {
                return false;
            }
            claim.owner = lease.owner_uuid;
            claim.epoch = claim.epoch.max(lease.epoch);
            claim.expires_at = lease.expires_at;
            return true;
        }
        self.claims.push(RegionClaim {
            region: lease.region,
            owner: lease.owner_uuid,
            epoch: lease.epoch,
            expires_at: lease.expires_at,
        });
        true
    }

    /// 把自己的区域记为空闲，保留发过的 epoch；区域已归别人时不改归属与到期时间。
    pub fn release(&mut self, region: RegionKey, owner: PlayerId, epoch: u64) {
        if let Some(claim) = self
            .claims
            .iter_mut()
            .find(|claim| claim.region == region)
        {
            claim.epoch = claim.epoch.max(epoch);
            if claim.owner == owner {
                claim.expires_at = 0;
            }
        } else {
            self.claims.push(RegionClaim {
                region,
                owner: PlayerId([0; 16]),
                epoch,
                expires_at: 0,
            });
        }
    }

    /// 区域空闲时给出下一个 epoch 并占住；被别人占着且未过期时返回 `None`。
    /// `core_issued` 是这条核心此前为该区域发出过的最大 epoch，结果至少比它大一。
    pub fn reserve(
        &mut self,
        region: RegionKey,
        owner: PlayerId,
        core_issued: Option<u64>,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Option<u64> {
        let base = match self.claims.iter().find(|claim| claim.region == region) {
            Some(claim) => {
                if claim.expires_at > now_ms && claim.owner != owner {
                    return None;
                }
                claim.epoch
            }
            None => 0,
        };
        let epoch = base.max(core_issued.unwrap_or(0)) + 1;
        let expires_at = now_ms.saturating_add(ttl_ms);
        if let Some(claim) = self
            .claims
            .iter_mut()
            .find(|claim| claim.region == region)
        {
            claim.owner = owner;
            claim.epoch = epoch;
            claim.expires_at = expires_at;
        } else {
            self.claims.push(RegionClaim {
                region,
                owner,
                epoch,
                expires_at,
            });
        }
        Some(epoch)
    }

    /// 合并另一份归属表：已过期的副本不能覆盖本表里正在生效的归属；两份都生效时取到期更晚者，
    /// 都过期时取到期更晚或 epoch 更大者。epoch 取两者中的最大值，之后的授予不会复用旧 epoch。
    /// 用于重启后把各玩家数据里的副本与内存里的表并起来，接入玩家时也用它。
    pub fn merge(&mut self, other: &RegionClaims, now_ms: i64) {
        for incoming in &other.claims {
            let Some(existing) = self
                .claims
                .iter_mut()
                .find(|claim| claim.region == incoming.region)
            else {
                self.claims.push(*incoming);
                continue;
            };
            let epoch = existing.epoch.max(incoming.epoch);
            let existing_live = existing.expires_at > now_ms;
            let incoming_live = incoming.expires_at > now_ms;
            let take_incoming = if incoming_live {
                !existing_live || incoming.expires_at > existing.expires_at
            } else if existing_live {
                false
            } else {
                incoming.expires_at > existing.expires_at || incoming.epoch > existing.epoch
            };
            if take_incoming {
                *existing = *incoming;
            }
            existing.epoch = epoch;
        }
    }

    /// 某区域当前有效的 owner；没有记录或已过期时返回 `None`。
    pub fn owner_at(&self, region: RegionKey, now_ms: i64) -> Option<PlayerId> {
        self.claims
            .iter()
            .find(|claim| claim.region == region && claim.expires_at > now_ms)
            .map(|claim| claim.owner)
    }

    /// 某区域记下的最大 epoch；没有记录时返回 `None`。
    pub fn epoch(&self, region: RegionKey) -> Option<u64> {
        self.claims
            .iter()
            .find(|claim| claim.region == region)
            .map(|claim| claim.epoch)
    }

    pub fn len(&self) -> usize {
        self.claims.len()
    }

    pub fn is_empty(&self) -> bool {
        self.claims.is_empty()
    }

    /// 编码成可落盘的字节；带格式版本。
    pub fn to_bytes(&self) -> Vec<u8> {
        let data = ClaimsData {
            version: CLAIMS_VERSION,
            claims: self.claims.clone(),
        };
        postcard::to_allocvec(&data).expect("region claims encode")
    }

    /// 从落盘字节还原；版本不符或字节解不开时返回 `None`。
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let data: ClaimsData = postcard::from_bytes(bytes).ok()?;
        if data.version != CLAIMS_VERSION {
            return None;
        }
        Some(Self {
            claims: data.claims,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct ClaimsData {
    version: u8,
    claims: Vec<RegionClaim>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region(x: i32) -> RegionKey {
        RegionKey { x, z: 0 }
    }

    fn lease(region: RegionKey, owner: u8, epoch: u64, expires_at: i64) -> Lease {
        Lease {
            region,
            owner_uuid: PlayerId([owner; 16]),
            epoch,
            expires_at,
            tick_budget_ms: 50,
            subscribers: Vec::new(),
        }
    }

    #[test]
    fn reserve_blocks_other_owners_until_expiry() {
        let mut claims = RegionClaims::new();
        let a = PlayerId([1; 16]);
        let b = PlayerId([2; 16]);
        assert_eq!(claims.owner_at(region(0), 0), None);
        assert_eq!(claims.reserve(region(0), a, None, 1_000, 60_000), Some(1));
        assert_eq!(claims.owner_at(region(0), 1_000), Some(a));
        assert_eq!(claims.reserve(region(0), b, None, 1_000, 60_000), None);
        assert_eq!(claims.owner_at(region(0), 60_999), Some(a));
        // 到期后别的玩家才能接手，epoch 加一。
        assert_eq!(claims.owner_at(region(0), 61_000), None);
        assert_eq!(claims.reserve(region(0), b, None, 61_000, 60_000), Some(2));
        assert_eq!(claims.owner_at(region(0), 61_000), Some(b));
        assert_eq!(claims.epoch(region(0)), Some(2));
    }

    #[test]
    fn reserve_takes_the_largest_known_epoch() {
        let mut claims = RegionClaims::new();
        let a = PlayerId([1; 16]);
        // 这条核心此前给这个区域发过 epoch 10，新租约至少 11。
        assert_eq!(claims.reserve(region(1), a, Some(10), 100, 1_000), Some(11));
        assert_eq!(claims.epoch(region(1)), Some(11));
        // 归属表里的 epoch 高于核心记录时也取较大者。
        let mut claims = RegionClaims::new();
        assert_eq!(claims.reserve(region(2), a, None, 100, 1_000), Some(1));
        claims.release(region(2), a, 5);
        assert_eq!(claims.reserve(region(2), a, Some(2), 100, 1_000), Some(6));
    }

    #[test]
    fn release_only_frees_the_owner() {
        let mut claims = RegionClaims::new();
        let a = PlayerId([1; 16]);
        let b = PlayerId([2; 16]);
        let c = PlayerId([3; 16]);
        assert_eq!(claims.reserve(region(3), a, None, 1_000, 60_000), Some(1));
        // 别人来释放不会清掉 a 的占位，但 epoch 记为 5。
        claims.release(region(3), b, 5);
        assert_eq!(claims.owner_at(region(3), 2_000), Some(a));
        assert_eq!(claims.reserve(region(3), c, None, 2_000, 60_000), None);
        assert_eq!(claims.epoch(region(3)), Some(5));
        // a 自己释放后别人才能拿，epoch 接着 5 往上走。
        claims.release(region(3), a, 6);
        assert_eq!(claims.owner_at(region(3), 2_000), None);
        assert_eq!(claims.reserve(region(3), c, None, 2_000, 60_000), Some(7));
    }

    #[test]
    fn claims_roundtrip_with_version() {
        let mut claims = RegionClaims::new();
        let a = PlayerId([1; 16]);
        assert_eq!(claims.reserve(region(5), a, None, 1_000, 60_000), Some(1));
        let bytes = claims.to_bytes();
        let restored = RegionClaims::from_bytes(&bytes).expect("roundtrip");
        assert_eq!(restored.owner_at(region(5), 1_000), Some(a));
        assert_eq!(restored.epoch(region(5)), Some(1));
        assert!(RegionClaims::from_bytes(&[]).is_none());
        let mut wrong_version = bytes.clone();
        wrong_version[0] = 2;
        assert!(RegionClaims::from_bytes(&wrong_version).is_none());
    }

    #[test]
    fn merge_keeps_the_later_epoch_and_expiry() {
        let mut current = RegionClaims::new();
        let a = PlayerId([1; 16]);
        let b = PlayerId([2; 16]);
        assert_eq!(current.reserve(region(6), a, None, 1_000, 5_000), Some(1));
        assert_eq!(current.reserve(region(7), b, None, 1_000, 5_000), Some(1));

        let mut other = RegionClaims::new();
        // 区域 6 的 epoch 更旧，不能覆盖。
        assert_eq!(other.reserve(region(6), b, None, 1_000, 9_000), Some(1));
        other.release(region(6), b, 2);
        other.release(region(6), b, 3);
        // 区域 7 同 epoch、到期更晚，取较晚的。
        assert!(other.adopt(&lease(region(7), 2, 1, 9_000), 1_000));
        // 区域 8 只在另一份里有。
        assert_eq!(other.reserve(region(8), a, None, 1_000, 5_000), Some(1));

        current.merge(&other, 1_000);
        assert_eq!(current.epoch(region(6)), Some(3));
        assert_eq!(current.epoch(region(7)), Some(1));
        assert_eq!(current.owner_at(region(8), 1_000), Some(a));

        // 反向合并：epoch 更大的留下。
        let mut newer = RegionClaims::new();
        assert_eq!(newer.reserve(region(6), a, Some(3), 2_000, 5_000), Some(4));
        current.merge(&newer, 2_000);
        assert_eq!(current.epoch(region(6)), Some(4));
        assert_eq!(current.owner_at(region(6), 2_000), Some(a));
    }

    #[test]
    fn merge_keeps_a_live_owner_and_adopts_the_largest_epoch() {
        let mut current = RegionClaims::new();
        let a = PlayerId([1; 16]);
        let b = PlayerId([2; 16]);
        assert_eq!(
            current.reserve(region(6), b, Some(4), 1_000, 50_000),
            Some(5)
        );
        // a 的旧数据 epoch 更大，但对应归属早已过期。
        let mut stale = RegionClaims::new();
        assert_eq!(stale.reserve(region(6), a, Some(10), 0, 1_000), Some(11));
        current.merge(&stale, 2_000);
        assert_eq!(current.owner_at(region(6), 2_000), Some(b));
        assert_eq!(current.epoch(region(6)), Some(11));
        // b 的归属到期后，a 按抬过的 epoch 接手。
        assert_eq!(current.reserve(region(6), a, None, 60_000, 5_000), Some(12));
    }

    #[test]
    fn merge_takes_the_later_live_owner() {
        let mut current = RegionClaims::new();
        let mut other = RegionClaims::new();
        let a = PlayerId([1; 16]);
        let b = PlayerId([2; 16]);
        // 两份归属都还在生效：到期更晚的 b 是更晚的会话，接管该区域。
        assert_eq!(current.reserve(region(8), a, Some(1), 0, 5_000), Some(2));
        assert_eq!(other.reserve(region(8), b, Some(4), 0, 9_000), Some(5));
        current.merge(&other, 1_000);
        assert_eq!(current.owner_at(region(8), 1_000), Some(b));
        assert_eq!(current.epoch(region(8)), Some(5));
        // 反过来，更早的副本不能抢回。
        let mut older = RegionClaims::new();
        assert_eq!(older.reserve(region(8), a, Some(2), 0, 4_000), Some(3));
        current.merge(&older, 1_000);
        assert_eq!(current.owner_at(region(8), 1_000), Some(b));
        assert_eq!(current.epoch(region(8)), Some(5));
    }

    #[test]
    fn merge_prefers_the_later_expiry_when_neither_is_live() {
        let mut current = RegionClaims::new();
        let mut other = RegionClaims::new();
        let a = PlayerId([1; 16]);
        let b = PlayerId([2; 16]);
        assert_eq!(current.reserve(region(7), a, Some(3), 0, 1_000), Some(4));
        assert_eq!(other.reserve(region(7), b, Some(9), 0, 2_000), Some(10));
        current.merge(&other, 5_000);
        assert_eq!(current.epoch(region(7)), Some(10));
        assert_eq!(current.owner_at(region(7), 1_500), Some(b));
    }

    #[test]
    fn adopt_restores_ownership_and_lets_a_later_epoch_take_over() {
        let mut claims = RegionClaims::new();
        let a = PlayerId([1; 16]);
        let b = PlayerId([2; 16]);
        assert!(claims.adopt(&lease(region(4), 1, 3, 5_000), 1_000));
        assert_eq!(claims.owner_at(region(4), 1_000), Some(a));
        assert_eq!(claims.epoch(region(4)), Some(3));
        // 同一 epoch 不能让别的玩家接管（表里的占位还没过期）。
        assert!(!claims.adopt(&lease(region(4), 2, 3, 8_000), 1_000));
        // 更晚的 epoch 来自更晚的授予，可以接管旧的表项。
        assert!(claims.adopt(&lease(region(4), 2, 9, 8_000), 1_000));
        assert_eq!(claims.owner_at(region(4), 1_000), Some(b));
        assert_eq!(claims.epoch(region(4)), Some(9));
        // 比表里 epoch 小的旧快照不能抢回去。
        assert!(!claims.adopt(&lease(region(4), 1, 5, 9_000), 1_000));
        // 同一个 owner 重复登记会把到期时间往后推。
        assert!(claims.adopt(&lease(region(4), 2, 9, 20_000), 6_000));
        assert_eq!(claims.owner_at(region(4), 15_000), Some(b));
    }
}
