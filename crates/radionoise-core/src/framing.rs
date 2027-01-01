//! 帧与逻辑之间的胶水：自定义载荷通道把一帧的字节原样交进来、原样拿出去。
use radionoise_wire::frame::{Frame, FrameError, LENGTH_PREFIX_LEN, MAX_FRAME_LEN};
use radionoise_wire::messages::Message;

/// 把一条消息装成带长度前缀的完整帧。
pub fn encode_message(message: &Message, corr_id: u32) -> Result<Vec<u8>, FrameError> {
    message.to_frame(corr_id)?.encode()
}

/// 从完整帧字节里取 `(corr_id, 消息)`。
pub fn decode_frame(bytes: &[u8]) -> Result<(u32, Message), FrameError> {
    let frame = Frame::decode(bytes)?;
    let corr_id = frame.corr_id;
    let message = frame.message()?;
    Ok((corr_id, message))
}

/// 一个载荷里连续装的若干完整帧。空载荷返回空列表。
pub fn decode_frames(mut bytes: &[u8]) -> Result<Vec<(u32, Message)>, FrameError> {
    let mut frames = Vec::new();
    while !bytes.is_empty() {
        if bytes.len() < LENGTH_PREFIX_LEN {
            return Err(FrameError::Truncated {
                need: LENGTH_PREFIX_LEN,
                got: bytes.len(),
            });
        }
        let declared = u32::from_le_bytes(bytes[..LENGTH_PREFIX_LEN].try_into().unwrap()) as usize;
        let total = LENGTH_PREFIX_LEN + declared;
        if total > MAX_FRAME_LEN {
            return Err(FrameError::TooLarge { len: total });
        }
        if bytes.len() < total {
            return Err(FrameError::Truncated {
                need: total,
                got: bytes.len(),
            });
        }
        let (head, tail) = bytes.split_at(total);
        frames.push(decode_frame(head)?);
        bytes = tail;
    }
    Ok(frames)
}

/// 把完整帧装进自定义载荷。单帧超过 `max_payload` 时仍单独装一个；其余按顺序合并到上限附近。
pub fn pack_frames(frames: &[Vec<u8>], max_payload: usize) -> Vec<Vec<u8>> {
    let mut payloads = Vec::new();
    let mut batch = Vec::new();
    for frame in frames {
        if frame.len() > max_payload {
            if !batch.is_empty() {
                payloads.push(std::mem::take(&mut batch));
            }
            payloads.push(frame.clone());
            continue;
        }
        if !batch.is_empty() && batch.len() + frame.len() > max_payload {
            payloads.push(std::mem::take(&mut batch));
        }
        batch.extend_from_slice(frame);
    }
    if !batch.is_empty() {
        payloads.push(batch);
    }
    payloads
}

#[cfg(test)]
mod tests {
    use super::*;
    use radionoise_wire::messages::{
        CapabilityBitmap, Hello, LocalMetrics, Message, NatType, Platform,
    };

    fn hello() -> Message {
        Message::Hello(Hello {
            protocol_version: 1,
            host_api_version: 0,
            content_schema_version: 1,
            world_format_version: 26,
            platform: Platform {
                os: "linux".into(),
                arch: "x86_64".into(),
            },
            cache_digest: [0; 32],
            caps: CapabilityBitmap::HOST,
            local_metrics: LocalMetrics {
                cpu_cores: 1,
                mem_mb: 1,
                uplink_kbps: 1,
                nat_type: NatType::Unknown,
            },
            session_pubkey: [0; 32],
        })
    }

    #[test]
    fn roundtrip() {
        let bytes = encode_message(&hello(), 7).unwrap();
        let (corr, message) = decode_frame(&bytes).unwrap();
        assert_eq!(corr, 7);
        assert_eq!(message, hello());
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode_frame(&[0, 1, 2]).is_err());
    }

    #[test]
    fn multiple_frames_in_one_payload() {
        let mut payload = encode_message(&hello(), 7).unwrap();
        payload.extend_from_slice(
            &encode_message(&Message::Revoke(radionoise_wire::messages::Revoke {
                region: radionoise_wire::messages::RegionKey { x: 1, z: -2 },
                epoch: 3,
            }), 8)
            .unwrap(),
        );
        let frames = decode_frames(&payload).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].0, 7);
        assert_eq!(frames[0].1, hello());
        assert_eq!(
            frames[1],
            (
                8,
                Message::Revoke(radionoise_wire::messages::Revoke {
                    region: radionoise_wire::messages::RegionKey { x: 1, z: -2 },
                    epoch: 3,
                })
            )
        );
        assert!(decode_frames(&[]).unwrap().is_empty());
        payload.push(0);
        assert!(decode_frames(&payload).is_err());
        let mut short = encode_message(&hello(), 7).unwrap();
        short.pop();
        assert!(decode_frames(&short).is_err());
    }

    #[test]
    fn pack_frames_splits_at_the_cap() {
        let frame = |fill: u8, len: usize| vec![fill; len];
        let a = frame(1, 30);
        let b = frame(2, 30);
        let c = frame(3, 70);
        let big = frame(4, 80);
        let payloads = pack_frames(&[a.clone(), b.clone(), c.clone(), big.clone()], 64);
        assert_eq!(payloads.len(), 3);
        assert_eq!(payloads[0].len(), 60);
        assert_eq!(payloads[1], c);
        assert_eq!(payloads[2], big);
        assert!(pack_frames(&[], 64).is_empty());
        assert_eq!(pack_frames(&[a.clone()], 64), vec![a]);
    }
}
