//! 每方向的持久压缩流。每个载荷是一批完整帧，压缩后带 5 字节信封：
//! `version: u8 | plain_len: u32 LE | raw deflate bytes`。
//! 压缩历史跨载荷保留，批次边界用 sync flush 标出。

use std::fmt;

use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress};

/// 单批解压后的字节上限。
pub const MAX_BATCH_BYTES: usize = 1024 * 1024;
/// 信封里版本与明文长度占用的字节数。
pub const ENVELOPE_HEADER_LEN: usize = 5;
const ENVELOPE_VERSION: u8 = 1;
const CHUNK: usize = 16 * 1024;

#[derive(Debug)]
pub enum CompressError {
    TooLarge { len: usize },
    BadEnvelope,
    LengthMismatch { expected: usize, actual: usize },
    Deflate(String),
}

impl fmt::Display for CompressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { len } => write!(f, "批次过大：{len} 字节，上限 {MAX_BATCH_BYTES}"),
            Self::BadEnvelope => f.write_str("压缩批次信封不对"),
            Self::LengthMismatch { expected, actual } => {
                write!(f, "解压长度不符：期望 {expected}，得到 {actual}")
            }
            Self::Deflate(error) => write!(f, "压缩流损坏：{error}"),
        }
    }
}

impl std::error::Error for CompressError {}

/// 发送方向的压缩器。一个连接一条流，创建后一直复用。
pub struct BatchCompressor {
    inner: Compress,
}

impl BatchCompressor {
    pub fn new() -> Self {
        Self {
            inner: Compress::new(Compression::new(4), false),
        }
    }

    /// 压缩一批明文字节，返回信封。明文长度先校验上限。
    pub fn compress(&mut self, input: &[u8]) -> Result<Vec<u8>, CompressError> {
        if input.len() > MAX_BATCH_BYTES {
            return Err(CompressError::TooLarge { len: input.len() });
        }
        let body = self.deflate(input)?;
        let mut out = Vec::with_capacity(ENVELOPE_HEADER_LEN + body.len());
        out.push(ENVELOPE_VERSION);
        out.extend_from_slice(&(input.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    fn deflate(&mut self, mut input: &[u8]) -> Result<Vec<u8>, CompressError> {
        let mut out = Vec::with_capacity(input.len() / 2 + 64);
        let mut buf = [0u8; CHUNK];
        let mut rounds = 0usize;
        loop {
            rounds += 1;
            if rounds > 100_000 {
                return Err(CompressError::Deflate("压缩没有结束".into()));
            }
            let before_in = self.inner.total_in();
            let before_out = self.inner.total_out();
            self.inner
                .compress(input, &mut buf, FlushCompress::Sync)
                .map_err(|error| CompressError::Deflate(error.to_string()))?;
            let consumed = (self.inner.total_in() - before_in) as usize;
            let produced = (self.inner.total_out() - before_out) as usize;
            input = &input[consumed..];
            out.extend_from_slice(&buf[..produced]);
            if input.is_empty() && produced == 0 {
                break;
            }
            if consumed == 0 && produced == 0 {
                return Err(CompressError::Deflate("压缩没有进展".into()));
            }
        }
        Ok(out)
    }
}

impl Default for BatchCompressor {
    fn default() -> Self {
        Self::new()
    }
}

/// 接收方向的解压器。和发送端一样跨批次保留历史。
pub struct BatchDecompressor {
    inner: Decompress,
}

impl BatchDecompressor {
    pub fn new() -> Self {
        Self {
            inner: Decompress::new(false),
        }
    }

    pub fn decompress(&mut self, envelope: &[u8]) -> Result<Vec<u8>, CompressError> {
        if envelope.len() < ENVELOPE_HEADER_LEN || envelope[0] != ENVELOPE_VERSION {
            return Err(CompressError::BadEnvelope);
        }
        let expected = u32::from_le_bytes(envelope[1..ENVELOPE_HEADER_LEN].try_into().unwrap())
            as usize;
        if expected > MAX_BATCH_BYTES {
            return Err(CompressError::TooLarge { len: expected });
        }
        let mut input = &envelope[ENVELOPE_HEADER_LEN..];
        let mut out = Vec::with_capacity(expected);
        let mut buf = [0u8; CHUNK];
        let mut rounds = 0usize;
        loop {
            rounds += 1;
            if rounds > 100_000 {
                return Err(CompressError::Deflate("解压没有结束".into()));
            }
            let before_in = self.inner.total_in();
            let before_out = self.inner.total_out();
            self.inner
                .decompress(input, &mut buf, FlushDecompress::None)
                .map_err(|error| CompressError::Deflate(error.to_string()))?;
            let consumed = (self.inner.total_in() - before_in) as usize;
            let produced = (self.inner.total_out() - before_out) as usize;
            input = &input[consumed..];
            if produced > 0 {
                if out.len() + produced > expected {
                    return Err(CompressError::LengthMismatch {
                        expected,
                        actual: out.len() + produced,
                    });
                }
                out.extend_from_slice(&buf[..produced]);
            }
            if input.is_empty() && produced == 0 {
                break;
            }
            if consumed == 0 && produced == 0 {
                return Err(CompressError::Deflate("解压没有进展".into()));
            }
        }
        if out.len() != expected {
            return Err(CompressError::LengthMismatch {
                expected,
                actual: out.len(),
            });
        }
        Ok(out)
    }
}

impl Default for BatchDecompressor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_keeps_history_across_batches() {
        let mut encoder = BatchCompressor::new();
        let mut decoder = BatchDecompressor::new();
        let first = vec![b'a'; 4096];
        let second = b"short batch".to_vec();
        let third: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
        let mut encoded = Vec::new();
        for batch in [&first, &second, &third] {
            let envelope = encoder.compress(batch).unwrap();
            encoded.push(envelope);
        }
        for (batch, envelope) in [&first, &second, &third].into_iter().zip(encoded) {
            assert_eq!(&decoder.decompress(&envelope).unwrap(), batch);
        }
    }

    #[test]
    fn repeated_batches_become_tiny() {
        let mut encoder = BatchCompressor::new();
        let mut decoder = BatchDecompressor::new();
        let base: Vec<u8> = (0..400u32).map(|i| b'a' + (i % 26) as u8).collect();
        let first = encoder.compress(&base).unwrap();
        assert_eq!(decoder.decompress(&first).unwrap(), base);
        let second = encoder.compress(&base).unwrap();
        assert_eq!(decoder.decompress(&second).unwrap(), base);
        assert!(second.len() < 40, "重复批次仍然很大：{} 字节", second.len());
    }

    #[test]
    fn similar_messages_shrink_a_lot() {
        let mut encoder = BatchCompressor::new();
        let mut decoder = BatchDecompressor::new();
        let base: Vec<u8> = (0..500u32)
            .map(|i| b"block-entity-payload-".get(i as usize % 20).copied().unwrap_or(b'x'))
            .collect();
        let mut raw = 0usize;
        let mut encoded = 0usize;
        for i in 0..500u32 {
            let mut message = base.clone();
            message[100] = (i & 0xff) as u8;
            message[101] = (i >> 8) as u8;
            let envelope = encoder.compress(&message).unwrap();
            assert_eq!(decoder.decompress(&envelope).unwrap(), message);
            raw += message.len();
            encoded += envelope.len();
        }
        assert!(encoded * 10 < raw * 3, "压缩率不够：{encoded}/{raw}");
    }

    #[test]
    fn rejects_bad_envelopes_and_tampering() {
        let mut encoder = BatchCompressor::new();
        let envelope = encoder.compress(b"hello").unwrap();
        let mut decoder = BatchDecompressor::new();
        assert!(matches!(
            decoder.decompress(&[2, 0, 0, 0, 0]),
            Err(CompressError::BadEnvelope)
        ));
        assert!(decoder.decompress(&envelope[..4]).is_err());
        let mut too_long = envelope.clone();
        too_long[1..5].copy_from_slice(&(77u32).to_le_bytes());
        assert!(decoder.decompress(&too_long).is_err());
    }
}
