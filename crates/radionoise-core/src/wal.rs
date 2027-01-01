//! 本地 WAL 的纯逻辑：记录帧、连续性校验、摘要与裁剪，以及掉电后对尾部残帧的恢复。
//! 文件读写由宿主负责；这里只处理字节序与规则。

use std::collections::HashMap;
use std::fmt;

use radionoise_wire::messages::{Epoch, RegionKey};

use crate::host::Host;

/// 一条本地变更记录。`seq` 在同一 (region, epoch) 上连续递增。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalRecord {
    pub region: RegionKey,
    pub epoch: Epoch,
    pub tick: u64,
    pub seq: u64,
    pub payload: Vec<u8>,
}

/// RESUME 对账用的区间，同一 (region, epoch) 内 `from_seq..=to_seq`。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalSummary {
    pub region: RegionKey,
    pub epoch: Epoch,
    pub from_seq: u64,
    pub to_seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalError {
    Sequence { expected: u64, got: u64 },
    TickBackwards { last: u64, got: u64 },
    TooLarge,
    /// 本地 WAL 超过调用方给的上限；这一条没写进去，区块表也没变。
    Full { limit: usize, used: usize, need: usize },
    /// 本地 WAL 超过调用方给的时间上限；这一条没写进去，区块表也没变。
    Expired { since_ms: u64, now_ms: u64, limit_ms: u64 },
}

impl fmt::Display for WalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sequence { expected, got } => {
                write!(f, "序号不连续：期望 {expected}，得到 {got}")
            }
            Self::TickBackwards { last, got } => write!(f, "tick 倒退：上一记录 {last}，新记录 {got}"),
            Self::TooLarge => f.write_str("记录过大"),
            Self::Full { limit, used, need } => write!(
                f,
                "WAL 写不下：上限 {limit} 字节，已有 {used}，本条约 {need}"
            ),
            Self::Expired {
                since_ms,
                now_ms,
                limit_ms,
            } => write!(
                f,
                "WAL 超过时限：从 {since_ms} 毫秒到 {now_ms} 毫秒，上限 {limit_ms} 毫秒"
            ),
        }
    }
}

impl std::error::Error for WalError {}

const FRAME_HEADER: usize = 8;
const BODY_HEADER: usize = 4 + 4 + 8 + 8 + 8 + 4;

#[derive(Default)]
pub struct WalLog {
    records: Vec<WalRecord>,
    latest_seq: HashMap<(RegionKey, Epoch), u64>,
    latest_tick: HashMap<RegionKey, u64>,
}

impl WalLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn records(&self) -> &[WalRecord] {
        &self.records
    }

    /// 追加一条记录。seq 在同一 (region, epoch) 上必须接上一条，tick 在同一区域上不能倒退。
    pub fn append(&mut self, record: WalRecord) -> Result<(), WalError> {
        if record.seq == 0 {
            return Err(WalError::Sequence {
                expected: 1,
                got: 0,
            });
        }
        if let Some(last) = self.latest_tick.get(&record.region)
            && record.tick < *last
        {
            return Err(WalError::TickBackwards {
                last: *last,
                got: record.tick,
            });
        }
        if let Some(last) = self.latest_seq.get(&(record.region, record.epoch)) {
            let expected = last.saturating_add(1);
            if record.seq != expected {
                return Err(WalError::Sequence {
                    expected,
                    got: record.seq,
                });
            }
        }
        self.latest_seq
            .insert((record.region, record.epoch), record.seq);
        self.latest_tick.insert(record.region, record.tick);
        self.records.push(record);
        Ok(())
    }

    /// 每个 (region, epoch) 的序号区间，按区域和 epoch 排序。
    pub fn summary(&self) -> Vec<WalSummary> {
        let mut ranges: HashMap<(RegionKey, Epoch), (u64, u64)> = HashMap::new();
        for record in &self.records {
            let range = ranges
                .entry((record.region, record.epoch))
                .or_insert((record.seq, record.seq));
            range.0 = range.0.min(record.seq);
            range.1 = range.1.max(record.seq);
        }
        let mut out: Vec<(RegionKey, Epoch, u64, u64)> = ranges
            .into_iter()
            .map(|((region, epoch), (from, to))| (region, epoch, from, to))
            .collect();
        out.sort_by_key(|(region, epoch, _, _)| (region.x, region.z, *epoch));
        out.into_iter()
            .map(|(region, epoch, from_seq, to_seq)| WalSummary {
                region,
                epoch,
                from_seq,
                to_seq,
            })
            .collect()
    }

    /// 检查点落地后删掉该区域已经覆盖的序号。返回删掉的记录数。
    pub fn prune_through(&mut self, region: RegionKey, epoch: Epoch, through_seq: u64) -> usize {
        let before = self.records.len();
        self.records.retain(|record| {
            !(record.region == region && record.epoch == epoch && record.seq <= through_seq)
        });
        self.rebuild_index();
        before - self.records.len()
    }

    /// 丢掉某个 (region, epoch) 从 `from_seq` 起的记录，返回删掉的条数。
    pub fn discard_from(&mut self, region: RegionKey, epoch: Epoch, from_seq: u64) -> usize {
        let before = self.records.len();
        self.records.retain(|record| {
            !(record.region == region && record.epoch == epoch && record.seq >= from_seq)
        });
        self.rebuild_index();
        before - self.records.len()
    }

    fn rebuild_index(&mut self) {
        self.latest_seq.clear();
        self.latest_tick.clear();
        for record in &self.records {
            self.latest_seq
                .insert((record.region, record.epoch), record.seq);
            self.latest_tick.insert(record.region, record.tick);
        }
    }

    /// 某个区域在日志里的最大 tick，跨 epoch 取；没有记录时返回 `None`。
    pub fn latest_tick(&self, region: RegionKey) -> Option<u64> {
        self.latest_tick.get(&region).copied()
    }

    /// 记录按帧编码后的总字节数。
    pub fn byte_len(&self) -> usize {
        self.to_bytes().map_or(usize::MAX, |bytes| bytes.len())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, WalError> {
        let mut out = Vec::new();
        for record in &self.records {
            encode_record(record, &mut out)?;
        }
        Ok(out)
    }

    /// 从一帧序列恢复。遇到截断帧、校验错或不合规则的记录就停，返回有效前缀长度。
    pub fn from_bytes(bytes: &[u8]) -> (Self, usize) {
        let mut log = Self::new();
        let mut pos = 0usize;
        while pos + FRAME_HEADER <= bytes.len() {
            let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            let crc = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap());
            let start = pos + FRAME_HEADER;
            let Some(end) = start.checked_add(len) else {
                break;
            };
            if end > bytes.len() {
                break;
            }
            let body = &bytes[start..end];
            if crc32fast::hash(body) != crc {
                break;
            }
            let Some(record) = decode_body(body) else {
                break;
            };
            if log.append(record).is_err() {
                break;
            }
            pos = end;
        }
        (log, pos)
    }
}

/// 一条记录按帧编码后的字节数（含长度与校验头）。
pub fn record_frame_len(record: &WalRecord) -> Result<usize, WalError> {
    let payload_len = u32::try_from(record.payload.len()).map_err(|_| WalError::TooLarge)?;
    let body_len = BODY_HEADER
        .checked_add(payload_len as usize)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(WalError::TooLarge)?;
    Ok(FRAME_HEADER + body_len as usize)
}

fn encode_record(record: &WalRecord, out: &mut Vec<u8>) -> Result<(), WalError> {
    let payload_len = u32::try_from(record.payload.len()).map_err(|_| WalError::TooLarge)?;
    let body_len = BODY_HEADER
        .checked_add(record.payload.len())
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(WalError::TooLarge)?;
    let mut body = Vec::with_capacity(body_len as usize);
    body.extend_from_slice(&record.region.x.to_le_bytes());
    body.extend_from_slice(&record.region.z.to_le_bytes());
    body.extend_from_slice(&record.epoch.to_le_bytes());
    body.extend_from_slice(&record.tick.to_le_bytes());
    body.extend_from_slice(&record.seq.to_le_bytes());
    body.extend_from_slice(&payload_len.to_le_bytes());
    body.extend_from_slice(&record.payload);
    out.extend_from_slice(&body_len.to_le_bytes());
    out.extend_from_slice(&crc32fast::hash(&body).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(())
}

fn decode_body(body: &[u8]) -> Option<WalRecord> {
    if body.len() < BODY_HEADER {
        return None;
    }
    let mut at = 0;
    let x = i32::from_le_bytes(body[at..at + 4].try_into().ok()?);
    at += 4;
    let z = i32::from_le_bytes(body[at..at + 4].try_into().ok()?);
    at += 4;
    let epoch = u64::from_le_bytes(body[at..at + 8].try_into().ok()?);
    at += 8;
    let tick = u64::from_le_bytes(body[at..at + 8].try_into().ok()?);
    at += 8;
    let seq = u64::from_le_bytes(body[at..at + 8].try_into().ok()?);
    at += 8;
    let payload_len = u32::from_le_bytes(body[at..at + 4].try_into().ok()?) as usize;
    at += 4;
    if at.checked_add(payload_len)? != body.len() {
        return None;
    }
    Some(WalRecord {
        region: RegionKey { x, z },
        epoch,
        tick,
        seq,
        payload: body[at..].to_vec(),
    })
}

/// 挂在宿主文件上的 WAL：加载时从有效前缀恢复，追加只写新帧，裁剪整体重写。
pub struct HostWal {
    log: WalLog,
}

impl HostWal {
    pub fn load(host: &mut impl Host) -> Self {
        let bytes = host.wal_load();
        let (log, used) = WalLog::from_bytes(&bytes);
        if used < bytes.len() {
            host.wal_rewrite(&bytes[..used]);
        }
        Self { log }
    }

    pub fn append(&mut self, host: &mut impl Host, record: WalRecord) -> Result<(), WalError> {
        let mut frame = Vec::new();
        encode_record(&record, &mut frame)?;
        self.log.append(record)?;
        host.wal_append(&frame);
        Ok(())
    }

    pub fn prune_through(
        &mut self,
        host: &mut impl Host,
        region: RegionKey,
        epoch: Epoch,
        through_seq: u64,
    ) -> usize {
        let removed = self.log.prune_through(region, epoch, through_seq);
        if removed > 0
            && let Ok(bytes) = self.log.to_bytes()
        {
            host.wal_rewrite(&bytes);
        }
        removed
    }

    /// 丢掉某个 (region, epoch) 从 `from_seq` 起的记录，并把新内容重写回文件。
    pub fn discard_from(
        &mut self,
        host: &mut impl Host,
        region: RegionKey,
        epoch: Epoch,
        from_seq: u64,
    ) -> usize {
        let removed = self.log.discard_from(region, epoch, from_seq);
        if removed > 0
            && let Ok(bytes) = self.log.to_bytes()
        {
            host.wal_rewrite(&bytes);
        }
        removed
    }

    pub fn log(&self) -> &WalLog {
        &self.log
    }

    /// WAL 当前编码后的总字节数。
    pub fn byte_len(&self) -> usize {
        self.log.byte_len()
    }

    pub fn into_log(self) -> WalLog {
        self.log
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(x: i32, epoch: u64, tick: u64, seq: u64, payload: &[u8]) -> WalRecord {
        WalRecord {
            region: RegionKey { x, z: 0 },
            epoch,
            tick,
            seq,
            payload: payload.to_vec(),
        }
    }

    #[test]
    fn append_checks_sequence_and_tick() {
        let mut wal = WalLog::new();
        wal.append(record(1, 1, 10, 1, b"a")).unwrap();
        assert_eq!(
            wal.append(record(1, 1, 11, 3, b"c")),
            Err(WalError::Sequence {
                expected: 2,
                got: 3
            })
        );
        assert_eq!(
            wal.append(record(1, 1, 9, 2, b"b")),
            Err(WalError::TickBackwards { last: 10, got: 9 })
        );
        wal.append(record(1, 1, 11, 2, b"b")).unwrap();
        // 另一个区域有自己的序号与 tick。
        wal.append(record(2, 1, 3, 1, b"d")).unwrap();
        // 同区域的新 epoch 从自己的序号开始，tick 仍不能倒退。
        wal.append(record(1, 2, 12, 1, b"e")).unwrap();
        assert_eq!(wal.len(), 4);
    }

    #[test]
    fn summary_and_prune() {
        let mut wal = WalLog::new();
        for seq in 1..=4 {
            wal.append(record(1, 1, seq, seq, b"x")).unwrap();
        }
        wal.append(record(2, 1, 1, 1, b"y")).unwrap();
        let summary = wal.summary();
        assert_eq!(summary.len(), 2);
        assert_eq!(
            summary[0],
            WalSummary {
                region: RegionKey { x: 1, z: 0 },
                epoch: 1,
                from_seq: 1,
                to_seq: 4
            }
        );
        assert_eq!(wal.prune_through(RegionKey { x: 1, z: 0 }, 1, 2), 2);
        assert_eq!(wal.len(), 3);
        assert_eq!(wal.summary()[0].from_seq, 3);
        wal.append(record(1, 1, 5, 5, b"z")).unwrap();
        assert_eq!(
            wal.append(record(1, 1, 6, 4, b"old")),
            Err(WalError::Sequence {
                expected: 6,
                got: 4
            })
        );
        assert_eq!(wal.prune_through(RegionKey { x: 1, z: 0 }, 1, 4), 2);
        wal.append(record(1, 1, 7, 6, b"next")).unwrap();
    }

    #[test]
    fn recover_from_a_torn_tail() {
        let mut wal = WalLog::new();
        for seq in 1..=3 {
            wal.append(record(1, 1, seq, seq, &[seq as u8; 16]))
                .unwrap();
        }
        let bytes = wal.to_bytes().unwrap();
        let (recovered, used) = WalLog::from_bytes(&bytes);
        assert_eq!(used, bytes.len());
        assert_eq!(recovered.records(), wal.records());

        let mut torn = bytes.clone();
        torn.extend_from_slice(&[9, 0, 0, 0, 1, 2]);
        let (recovered, used) = WalLog::from_bytes(&torn);
        assert_eq!(used, bytes.len());
        assert_eq!(recovered.len(), 3);

        let mut corrupt = bytes.clone();
        *corrupt.last_mut().unwrap() ^= 0xff;
        let (recovered, used) = WalLog::from_bytes(&corrupt);
        assert_eq!(used, bytes.len() - FRAME_HEADER - BODY_HEADER - 16);
        assert_eq!(recovered.len(), 2);
    }

    #[test]
    fn host_wal_rewrites_torn_tail_and_appends_after_it() {
        let mut host = crate::mock::MockHost::default();
        let first_bytes;
        {
            let mut wal = HostWal::load(&mut host);
            wal.append(&mut host, record(1, 1, 10, 1, b"a")).unwrap();
            wal.append(&mut host, record(1, 1, 11, 2, b"b")).unwrap();
            first_bytes = host.wal().to_vec();
            assert_eq!(WalLog::from_bytes(&first_bytes).1, first_bytes.len());
        }

        let mut torn = first_bytes.clone();
        torn.extend_from_slice(&[8, 0, 0, 0, 9, 9, 9, 9, 1, 2]);
        host.set_wal(torn.clone());
        let mut wal = HostWal::load(&mut host);
        assert_eq!(wal.log().len(), 2);
        assert_eq!(host.wal(), first_bytes.as_slice());

        wal.append(&mut host, record(1, 1, 12, 3, b"c")).unwrap();
        let (recovered, used) = WalLog::from_bytes(host.wal());
        assert_eq!(used, host.wal().len());
        assert_eq!(recovered.len(), 3);

        assert_eq!(wal.prune_through(&mut host, RegionKey { x: 1, z: 0 }, 1, 2), 2);
        let (after, used) = WalLog::from_bytes(host.wal());
        assert_eq!(used, host.wal().len());
        assert_eq!(after.len(), 1);
        assert_eq!(after.records()[0].seq, 3);
    }

    #[test]
    fn host_wal_rejects_bad_record_without_touching_file() {
        let mut host = crate::mock::MockHost::default();
        let mut wal = HostWal::load(&mut host);
        wal.append(&mut host, record(1, 1, 10, 1, b"a")).unwrap();
        let before = host.wal().to_vec();
        assert_eq!(
            wal.append(&mut host, record(1, 1, 9, 2, b"b")),
            Err(WalError::TickBackwards { last: 10, got: 9 })
        );
        assert_eq!(host.wal(), before.as_slice());
        assert_eq!(wal.log().len(), 1);
    }

    #[test]
    fn discard_from_drops_only_the_target_tail() {
        let mut wal = WalLog::new();
        for seq in 1..=4 {
            wal.append(record(1, 1, seq, seq, b"x")).unwrap();
        }
        wal.append(record(2, 1, 1, 1, b"y")).unwrap();
        assert_eq!(wal.discard_from(RegionKey { x: 1, z: 0 }, 1, 3), 2);
        let seqs: Vec<u64> = wal
            .records()
            .iter()
            .map(|record| record.seq)
            .collect();
        assert_eq!(seqs, vec![1, 2, 1]);
        // 丢掉尾部后序号从缺口处接上。
        wal.append(record(1, 1, 5, 3, b"z")).unwrap();
        assert_eq!(wal.len(), 4);
    }
}
