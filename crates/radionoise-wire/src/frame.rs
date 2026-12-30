//! 帧格式：
//! `length: u32 LE（不含自身） | type: u16 | flags: u8 | ver: u8 | corr_id: u32 | payload: postcard`

use std::fmt;
use std::io::{self, Read, Write};

use crate::{FRAME_VERSION, messages::MessageType};

/// 长度前缀的宽度。
pub const LENGTH_PREFIX_LEN: usize = 4;
/// 长度前缀之后、payload 之前的头：type + flags + ver + corr_id。
pub const HEADER_LEN: usize = 2 + 1 + 1 + 4;
/// 整个编码帧（含 4 字节长度前缀）的上限。
pub const MAX_FRAME_LEN: usize = 1024 * 1024;
/// 单个 payload 的上限。
pub const MAX_PAYLOAD_LEN: usize = MAX_FRAME_LEN - LENGTH_PREFIX_LEN - HEADER_LEN;

/// 一帧。`flags` 目前没有定义的位，填 0。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub kind: MessageType,
    pub flags: u8,
    pub ver: u8,
    pub corr_id: u32,
    pub payload: Vec<u8>,
}

#[derive(Debug)]
pub enum FrameError {
    Truncated {
        need: usize,
        got: usize,
    },
    TooLarge {
        len: usize,
    },
    LengthMismatch {
        declared: usize,
        actual: usize,
    },
    FrameVersion {
        expected: u8,
        got: u8,
    },
    UnknownType(u16),
    Payload(postcard::Error),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { need, got } => write!(f, "帧被截断：需要 {need} 字节，只有 {got} 字节"),
            Self::TooLarge { len } => write!(f, "帧过大：{len} 字节，上限 {MAX_FRAME_LEN}"),
            Self::LengthMismatch { declared, actual } => {
                write!(f, "长度不符：声明 {declared} 字节，实到 {actual} 字节")
            }
            Self::FrameVersion { expected, got } => {
                write!(f, "帧格式版本不匹配：期望 {expected}，收到 {got}")
            }
            Self::UnknownType(code) => write!(f, "未知消息类型 {code}"),
            Self::Payload(error) => write!(f, "payload 解码失败：{error}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl Frame {
    /// 编码为带长度前缀的完整帧。
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        let total = LENGTH_PREFIX_LEN + HEADER_LEN + self.payload.len();
        if total > MAX_FRAME_LEN {
            return Err(FrameError::TooLarge { len: total });
        }
        let body_len = (HEADER_LEN + self.payload.len()) as u32;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&body_len.to_le_bytes());
        out.extend_from_slice(&self.kind.code().to_le_bytes());
        out.push(self.flags);
        out.push(self.ver);
        out.extend_from_slice(&self.corr_id.to_le_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// 从完整帧（含长度前缀）解码。
    pub fn decode(bytes: &[u8]) -> Result<Self, FrameError> {
        if bytes.len() < LENGTH_PREFIX_LEN {
            return Err(FrameError::Truncated {
                need: LENGTH_PREFIX_LEN,
                got: bytes.len(),
            });
        }
        let declared = u32::from_le_bytes(bytes[..LENGTH_PREFIX_LEN].try_into().unwrap()) as usize;
        if declared < HEADER_LEN {
            return Err(FrameError::Truncated {
                need: HEADER_LEN,
                got: declared,
            });
        }
        let total = LENGTH_PREFIX_LEN + declared;
        if total > MAX_FRAME_LEN {
            return Err(FrameError::TooLarge { len: total });
        }
        if bytes.len() != total {
            return Err(FrameError::LengthMismatch {
                declared: total,
                actual: bytes.len(),
            });
        }
        let body = &bytes[LENGTH_PREFIX_LEN..];
        let type_code = u16::from_le_bytes(body[..2].try_into().unwrap());
        let kind = MessageType::from_code(type_code)
            .ok_or(FrameError::UnknownType(type_code))?;
        let flags = body[2];
        let ver = body[3];
        if ver != FRAME_VERSION {
            return Err(FrameError::FrameVersion {
                expected: FRAME_VERSION,
                got: ver,
            });
        }
        let corr_id = u32::from_le_bytes(body[4..HEADER_LEN].try_into().unwrap());
        Ok(Self {
            kind,
            flags,
            ver,
            corr_id,
            payload: body[HEADER_LEN..].to_vec(),
        })
    }

    pub fn message(&self) -> Result<crate::messages::Message, FrameError> {
        crate::messages::Message::decode(self.kind, &self.payload).map_err(FrameError::Payload)
    }
}

/// 从流里读一帧。读到流尾且没有半帧时返回 `Ok(None)`。
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Frame>> {
    let mut prefix = [0u8; LENGTH_PREFIX_LEN];
    let mut got = 0;
    while got < LENGTH_PREFIX_LEN {
        match reader.read(&mut prefix[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "长度前缀被截断",
                ));
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let declared = u32::from_le_bytes(prefix) as usize;
    if declared < HEADER_LEN || LENGTH_PREFIX_LEN + declared > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            FrameError::TooLarge {
                len: LENGTH_PREFIX_LEN + declared,
            },
        ));
    }
    let mut full = vec![0u8; LENGTH_PREFIX_LEN + declared];
    full[..LENGTH_PREFIX_LEN].copy_from_slice(&prefix);
    reader.read_exact(&mut full[LENGTH_PREFIX_LEN..])?;
    Frame::decode(&full)
        .map(Some)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// 把一帧写进流。调用方负责缓冲与 flush。
pub fn write_frame<W: Write>(writer: &mut W, frame: &Frame) -> io::Result<()> {
    let bytes = frame
        .encode()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    writer.write_all(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: MessageType, payload: Vec<u8>) -> Frame {
        Frame {
            kind,
            flags: 0,
            ver: FRAME_VERSION,
            corr_id: 42,
            payload,
        }
    }

    #[test]
    fn roundtrip() {
        let f = frame(MessageType::Hello, vec![1, 2, 3]);
        let bytes = f.encode().unwrap();
        assert_eq!(bytes.len(), LENGTH_PREFIX_LEN + HEADER_LEN + 3);
        assert_eq!(Frame::decode(&bytes).unwrap(), f);
    }

    #[test]
    fn empty_payload_is_allowed() {
        let f = frame(MessageType::Grant, Vec::new());
        let bytes = f.encode().unwrap();
        assert_eq!(Frame::decode(&bytes).unwrap(), f);
    }

    #[test]
    fn rejects_oversized_frame() {
        let f = frame(MessageType::BlobChunk, vec![0; MAX_PAYLOAD_LEN + 1]);
        assert!(matches!(f.encode(), Err(FrameError::TooLarge { .. })));
    }

    #[test]
    fn rejects_truncated_frame() {
        let bytes = frame(MessageType::Hello, vec![1, 2, 3]).encode().unwrap();
        assert!(matches!(
            Frame::decode(&bytes[..bytes.len() - 1]),
            Err(FrameError::LengthMismatch { .. })
        ));
        assert!(matches!(
            Frame::decode(&bytes[..2]),
            Err(FrameError::Truncated { .. })
        ));
    }

    #[test]
    fn rejects_wrong_frame_version() {
        let mut f = frame(MessageType::Hello, vec![]);
        f.ver = FRAME_VERSION + 1;
        let mut bytes = f.encode().unwrap();
        bytes[LENGTH_PREFIX_LEN + 3] = FRAME_VERSION + 1;
        assert!(matches!(
            Frame::decode(&bytes),
            Err(FrameError::FrameVersion { .. })
        ));
    }

    #[test]
    fn rejects_unknown_type() {
        let mut bytes = frame(MessageType::Hello, vec![]).encode().unwrap();
        bytes[LENGTH_PREFIX_LEN..LENGTH_PREFIX_LEN + 2].copy_from_slice(&9999u16.to_le_bytes());
        assert!(matches!(Frame::decode(&bytes), Err(FrameError::UnknownType(9999))));
    }

    #[test]
    fn stream_roundtrip_and_eof() {
        let mut stream = Vec::new();
        write_frame(&mut stream, &frame(MessageType::Hello, vec![7])).unwrap();
        write_frame(&mut stream, &frame(MessageType::Grant, vec![])).unwrap();
        let mut cursor = io::Cursor::new(stream);
        assert_eq!(read_frame(&mut cursor).unwrap().unwrap().payload, vec![7]);
        assert_eq!(read_frame(&mut cursor).unwrap().unwrap().kind, MessageType::Grant);
        assert!(read_frame(&mut cursor).unwrap().is_none());
    }
}
