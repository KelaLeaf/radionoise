//! C1 对等通道的帧压缩层。
//!
//! 每条连接每个方向一条持续的 Zstd 流：消息之间保留压缩历史，重复出现的区块内容、状态字段
//! 与实体数据只压一次。每条记录是 `u32 长度（小端） + 压缩字节`，明文带 4 字节长度前缀，
//! 解码端据此切出完整消息并拒绝长度不符或超限的记录。

use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};

use radionoise_wire::compress::MAX_BATCH_BYTES;
use zstd::stream::raw::{Decoder, Encoder, InBuffer, Operation, OutBuffer};

mod peer;

pub use peer::{PeerLink, PeerLinkError};

/// 一条 C1 消息的明文上限，与 C0B 的批次上限一致。
pub const C1_MAX_MESSAGE: usize = MAX_BATCH_BYTES;
/// 一条记录里压缩字节的上限：1 MiB 明文加 Zstd 帧头与块头的余量。
pub const C1_MAX_COMPRESSED: usize = C1_MAX_MESSAGE + 4096;
/// 压缩级别。
pub const C1_LEVEL: i32 = 3;

/// C1 压缩层的错误。
#[derive(Debug)]
pub enum C1Error {
    /// 明文超过 [`C1_MAX_MESSAGE`]。
    MessageTooLarge(usize),
    /// 记录里的长度前缀与记录长度不符，或压缩数据超过 [`C1_MAX_COMPRESSED`]。
    BadRecord,
    /// Zstd 编解码失败或流已损坏。
    Codec(String),
    /// 对端关闭了连接。
    Closed,
    /// 传输读写失败。
    Io(String),
}

impl std::fmt::Display for C1Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MessageTooLarge(len) => {
                write!(f, "消息过大：{len} 字节，上限 {C1_MAX_MESSAGE}")
            }
            Self::BadRecord => write!(f, "C1 记录格式不对"),
            Self::Codec(error) => write!(f, "C1 压缩流错误：{error}"),
            Self::Closed => write!(f, "对端关闭了 C1 连接"),
            Self::Io(error) => write!(f, "C1 传输读写失败：{error}"),
        }
    }
}

impl std::error::Error for C1Error {}

fn codec(error: std::io::Error) -> C1Error {
    C1Error::Codec(error.to_string())
}

/// 每个方向一个：把消息压成记录。
pub struct C1Encoder {
    encoder: Encoder<'static>,
    output: Vec<u8>,
}

impl C1Encoder {
    pub fn new() -> Result<Self, C1Error> {
        Ok(Self {
            encoder: Encoder::new(C1_LEVEL).map_err(codec)?,
            output: Vec::with_capacity(64 * 1024),
        })
    }

    /// 压一条消息，返回一条记录：`u32 长度 + 压缩字节`。调用方按记录边界发送或写入传输层。
    pub fn encode(&mut self, payload: &[u8]) -> Result<Vec<u8>, C1Error> {
        if payload.len() > C1_MAX_MESSAGE {
            return Err(C1Error::MessageTooLarge(payload.len()));
        }
        let mut plain = Vec::with_capacity(4 + payload.len());
        plain.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        plain.extend_from_slice(payload);
        self.encode_plain(&plain)
    }

    /// 把多条消息合进一条记录：明文是各条的 `u32 长度 + 消息字节`，总长上限 [`C1_MAX_MESSAGE`]。
    pub fn encode_batch(&mut self, payloads: &[&[u8]]) -> Result<Vec<u8>, C1Error> {
        let total: usize = payloads.iter().map(|payload| 4 + payload.len()).sum();
        if total > C1_MAX_MESSAGE {
            return Err(C1Error::MessageTooLarge(total));
        }
        let mut plain = Vec::with_capacity(total);
        for payload in payloads {
            plain.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            plain.extend_from_slice(payload);
        }
        self.encode_plain(&plain)
    }

    fn encode_plain(&mut self, plain: &[u8]) -> Result<Vec<u8>, C1Error> {
        self.output.clear();
        let mut input = InBuffer::around(plain);
        while input.pos() < plain.len() {
            if self.output.len() == self.output.capacity() {
                self.output.reserve(64 * 1024);
            }
            let capacity = self.output.capacity();
            let start = self.output.len();
            let before = input.pos();
            let mut out = OutBuffer::around_pos(&mut self.output, start);
            self.encoder.run(&mut input, &mut out).map_err(codec)?;
            if input.pos() == before && self.output.len() < capacity {
                return Err(codec(std::io::Error::other("Zstd 编码没有消费输入")));
            }
        }
        loop {
            if self.output.len() == self.output.capacity() {
                self.output.reserve(64 * 1024);
            }
            let start = self.output.len();
            let mut out = OutBuffer::around_pos(&mut self.output, start);
            let remaining = self.encoder.flush(&mut out).map_err(codec)?;
            if remaining == 0 {
                break;
            }
        }
        if self.output.len() > C1_MAX_COMPRESSED {
            return Err(C1Error::BadRecord);
        }
        let mut record = Vec::with_capacity(4 + self.output.len());
        record.extend_from_slice(&(self.output.len() as u32).to_le_bytes());
        record.extend_from_slice(&self.output);
        Ok(record)
    }
}

/// 每个方向一个：把记录解回消息。
pub struct C1Decoder {
    decoder: Decoder<'static>,
    plain: Vec<u8>,
    scratch: Vec<u8>,
}

impl C1Decoder {
    pub fn new() -> Result<Self, C1Error> {
        Ok(Self {
            decoder: Decoder::new().map_err(codec)?,
            plain: Vec::new(),
            scratch: Vec::with_capacity(64 * 1024),
        })
    }

    /// 喂一条记录，返回其中解出的消息。记录里的长度必须与压缩数据精确匹配。
    pub fn decode(&mut self, record: &[u8]) -> Result<Vec<Vec<u8>>, C1Error> {
        let Some((length_prefix, compressed)) = record.split_at_checked(4) else {
            return Err(C1Error::BadRecord);
        };
        let length = u32::from_le_bytes([
            length_prefix[0],
            length_prefix[1],
            length_prefix[2],
            length_prefix[3],
        ]) as usize;
        if length == 0 || length > C1_MAX_COMPRESSED || compressed.len() != length {
            return Err(C1Error::BadRecord);
        }
        let mut input = InBuffer::around(compressed);
        while input.pos() < compressed.len() {
            let before = input.pos();
            self.scratch.clear();
            let mut out = OutBuffer::around(&mut self.scratch);
            self.decoder.run(&mut input, &mut out).map_err(codec)?;
            self.plain.extend_from_slice(&self.scratch);
            if input.pos() == before && self.scratch.is_empty() {
                return Err(codec(std::io::Error::other("Zstd 解码没有进展")));
            }
        }
        loop {
            self.scratch.clear();
            let mut out = OutBuffer::around(&mut self.scratch);
            let remaining = self.decoder.flush(&mut out).map_err(codec)?;
            self.plain.extend_from_slice(&self.scratch);
            if remaining == 0 {
                break;
            }
        }
        let mut messages = Vec::new();
        let mut offset = 0;
        while self.plain.len() - offset >= 4 {
            let length = u32::from_le_bytes([
                self.plain[offset],
                self.plain[offset + 1],
                self.plain[offset + 2],
                self.plain[offset + 3],
            ]) as usize;
            if length > C1_MAX_MESSAGE {
                return Err(C1Error::MessageTooLarge(length));
            }
            if self.plain.len() - offset < 4 + length {
                break;
            }
            messages.push(self.plain[offset + 4..offset + 4 + length].to_vec());
            offset += 4 + length;
        }
        self.plain.drain(..offset);
        Ok(messages)
    }
}

/// 一条直连上的收发器：把任意 `Read + Write` 字节流包成按记录的消息通道。
/// 握手、ticket 校验与对等发现由调用方在这之前完成；本层只承载已授权的消息。
pub struct C1Link<S> {
    stream: S,
    encoder: C1Encoder,
    decoder: C1Decoder,
    incoming: VecDeque<Vec<u8>>,
}

impl<S: Read + Write> C1Link<S> {
    pub fn new(stream: S) -> Result<Self, C1Error> {
        Ok(Self {
            stream,
            encoder: C1Encoder::new()?,
            decoder: C1Decoder::new()?,
            incoming: VecDeque::new(),
        })
    }

    /// 发一条消息：压成记录后整条写入。返回写入的字节数（含记录长度前缀）。
    pub fn send(&mut self, payload: &[u8]) -> Result<usize, C1Error> {
        let record = self.encoder.encode(payload)?;
        self.stream
            .write_all(&record)
            .map_err(|error| C1Error::Io(error.to_string()))?;
        Ok(record.len())
    }

    /// 一次发多条消息：同一条记录里的消息共用一次压缩，明文总长超过 [`C1_MAX_MESSAGE`] 时
    /// 切成多条记录；单条消息的明文超过上限时单独成记录。返回写入的总字节数。
    pub fn send_batch(&mut self, payloads: &[&[u8]]) -> Result<usize, C1Error> {
        if payloads.is_empty() {
            return Ok(0);
        }
        let mut written = 0usize;
        let mut batch: Vec<&[u8]> = Vec::new();
        let mut batch_size = 0usize;
        for payload in payloads {
            if payload.len() > C1_MAX_MESSAGE {
                return Err(C1Error::MessageTooLarge(payload.len()));
            }
            let need = 4 + payload.len();
            if need > C1_MAX_MESSAGE {
                if !batch.is_empty() {
                    written += self.write_batch(&mut batch)?;
                    batch_size = 0;
                }
                let record = self.encoder.encode(payload)?;
                self.stream
                    .write_all(&record)
                    .map_err(|error| C1Error::Io(error.to_string()))?;
                written += record.len();
                continue;
            }
            if !batch.is_empty() && batch_size + need > C1_MAX_MESSAGE {
                written += self.write_batch(&mut batch)?;
                batch_size = 0;
            }
            batch.push(payload);
            batch_size += need;
        }
        if !batch.is_empty() {
            written += self.write_batch(&mut batch)?;
        }
        Ok(written)
    }

    fn write_batch(&mut self, batch: &mut Vec<&[u8]>) -> Result<usize, C1Error> {
        let record = self.encoder.encode_batch(batch)?;
        batch.clear();
        self.stream
            .write_all(&record)
            .map_err(|error| C1Error::Io(error.to_string()))?;
        Ok(record.len())
    }

    /// 收下一条消息。对端关闭时返回 [`C1Error::Closed`]。
    pub fn recv(&mut self) -> Result<Vec<u8>, C1Error> {
        loop {
            if let Some(message) = self.incoming.pop_front() {
                return Ok(message);
            }
            let mut prefix = [0u8; 4];
            read_exact(&mut self.stream, &mut prefix)?;
            let length = u32::from_le_bytes(prefix) as usize;
            if length > C1_MAX_COMPRESSED {
                return Err(C1Error::BadRecord);
            }
            let mut compressed = vec![0u8; length];
            read_exact(&mut self.stream, &mut compressed)?;
            let mut record = Vec::with_capacity(4 + length);
            record.extend_from_slice(&prefix);
            record.extend_from_slice(&compressed);
            for message in self.decoder.decode(&record)? {
                self.incoming.push_back(message);
            }
        }
    }

    /// 取回底层字节流。
    pub fn into_inner(self) -> S {
        self.stream
    }
}

fn read_exact<S: Read>(stream: &mut S, mut buffer: &mut [u8]) -> Result<(), C1Error> {
    while !buffer.is_empty() {
        match stream.read(buffer) {
            Ok(0) => return Err(C1Error::Closed),
            Ok(read) => buffer = &mut buffer[read..],
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(C1Error::Io(error.to_string())),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(seed: u8, len: usize) -> Vec<u8> {
        (0..len)
            .map(|index| seed.wrapping_add((index % 251) as u8))
            .collect()
    }

    #[test]
    fn messages_roundtrip_in_order() {
        let mut encoder = C1Encoder::new().unwrap();
        let mut decoder = C1Decoder::new().unwrap();
        let inputs = vec![
            b"handover".to_vec(),
            payload(7, 0),
            payload(11, 300),
            payload(13, 100_000),
        ];
        for input in &inputs {
            let record = encoder.encode(input).unwrap();
            let messages = decoder.decode(&record).unwrap();
            assert_eq!(messages, vec![input.clone()]);
        }
    }

    #[test]
    fn batch_record_decodes_to_each_message_in_order() {
        let mut encoder = C1Encoder::new().unwrap();
        let mut decoder = C1Decoder::new().unwrap();
        let inputs = vec![
            b"one".to_vec(),
            Vec::new(),
            payload(7, 400),
            payload(9, 1000),
        ];
        let refs: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
        let record = encoder.encode_batch(&refs).unwrap();
        assert_eq!(decoder.decode(&record).unwrap(), inputs);
    }

    fn incompressible(seed: u8, len: usize) -> Vec<u8> {
        let mut state = u32::from(seed).wrapping_mul(0x9E37_79B9).wrapping_add(1);
        (0..len)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect()
    }

    #[test]
    fn large_incompressible_records_roundtrip() {
        let mut encoder = C1Encoder::new().unwrap();
        let mut decoder = C1Decoder::new().unwrap();
        let single = incompressible(1, 200_000);
        let record = encoder.encode(&single).unwrap();
        assert!(record.len() > 64 * 1024);
        assert_eq!(decoder.decode(&record).unwrap(), vec![single]);

        let parts = vec![
            incompressible(2, 150_000),
            incompressible(3, 150_000),
            incompressible(4, 150_000),
        ];
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        let record = encoder.encode_batch(&refs).unwrap();
        assert_eq!(decoder.decode(&record).unwrap(), parts);
    }

    #[test]
    fn batch_over_the_plaintext_cap_is_rejected() {
        let mut encoder = C1Encoder::new().unwrap();
        let big = vec![0u8; C1_MAX_MESSAGE / 2];
        assert!(matches!(
            encoder.encode_batch(&[big.as_slice(), big.as_slice()]),
            Err(C1Error::MessageTooLarge(_))
        ));
        assert!(encoder.encode_batch(&[]).is_ok());
    }

    #[test]
    fn history_makes_repeated_messages_smaller() {
        let first = payload(3, 64 * 1024);
        let mut second = first.clone();
        for index in (0..second.len()).step_by(4096) {
            second[index] ^= 0x5a;
        }
        let mut history = C1Encoder::new().unwrap();
        history.encode(&first).unwrap();
        let with_history = history.encode(&second).unwrap().len();
        let mut fresh = C1Encoder::new().unwrap();
        let without_history = fresh.encode(&second).unwrap().len();
        assert!(
            with_history < without_history,
            "有历史 {with_history} 字节，新流 {without_history} 字节"
        );
    }

    #[test]
    fn rejects_bad_records_without_panicking() {
        let mut encoder = C1Encoder::new().unwrap();
        let record = encoder.encode(b"hello").unwrap();
        let mut decoder = C1Decoder::new().unwrap();
        assert!(matches!(decoder.decode(&record[..3]), Err(C1Error::BadRecord)));
        assert!(matches!(
            decoder.decode(&record[..record.len() - 1]),
            Err(C1Error::BadRecord)
        ));
        let mut extra = record.clone();
        extra.push(0);
        assert!(matches!(decoder.decode(&extra), Err(C1Error::BadRecord)));
        let mut huge = vec![0u8; 4];
        huge[..4].copy_from_slice(&((C1_MAX_COMPRESSED as u32) + 1).to_le_bytes());
        assert!(matches!(decoder.decode(&huge), Err(C1Error::BadRecord)));

        let mut bad = record.clone();
        bad[4] ^= 0xff;
        let mut fresh = C1Decoder::new().unwrap();
        assert!(fresh.decode(&bad).is_err());
    }

    #[test]
    fn rejects_oversize_messages() {
        let mut encoder = C1Encoder::new().unwrap();
        assert!(matches!(
            encoder.encode(&vec![0u8; C1_MAX_MESSAGE + 1]),
            Err(C1Error::MessageTooLarge(_))
        ));
    }

    #[test]
    fn independent_streams_do_not_mix() {
        let mut a = C1Encoder::new().unwrap();
        let mut b = C1Encoder::new().unwrap();
        let mut da = C1Decoder::new().unwrap();
        let mut db = C1Decoder::new().unwrap();
        assert_eq!(da.decode(&a.encode(b"a-one").unwrap()).unwrap(), vec![b"a-one".to_vec()]);
        assert_eq!(db.decode(&b.encode(b"b-one").unwrap()).unwrap(), vec![b"b-one".to_vec()]);
        assert_eq!(da.decode(&a.encode(b"a-two").unwrap()).unwrap(), vec![b"a-two".to_vec()]);
        assert_eq!(db.decode(&b.encode(b"b-two").unwrap()).unwrap(), vec![b"b-two".to_vec()]);
    }
}
