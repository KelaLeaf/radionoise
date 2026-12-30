//! 帧与逻辑之间的胶水：自定义载荷通道把一帧的字节原样交进来、原样拿出去。
use radionoise_wire::frame::{Frame, FrameError};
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
}
