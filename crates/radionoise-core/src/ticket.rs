//! 会话密钥与票据签名（ed25519）。
//!
//! 权威用一把进程内的密钥给每张 `SessionTicket` 签名，公钥随 `HELLO_ACK` 交给加入方。加入方
//! 在会话里用自己这次生成的密钥签对等握手里的随机数，公钥写进票据的 `session_pubkey`。

use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, Verifier, VerifyingKey};
use radionoise_wire::messages::{SessionTicket, Signature};

/// 一把 ed25519 会话密钥。
pub struct SessionKeys {
    signing: SigningKey,
}

impl SessionKeys {
    /// 从 32 字节种子建密钥；种子来自宿主的随机源。
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(&seed),
        }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// 签一段消息（票据的字段串或对等握手里的随机数）。
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }
}

/// 用权威的密钥签一张票据。
pub fn sign_ticket(keys: &SessionKeys, ticket: &mut SessionTicket) {
    ticket.sig = Signature(keys.sign(&ticket.signing_bytes()));
}

/// 校验票据签名；公钥不合法或签名不符都返回 `false`。
pub fn verify_ticket(authority_pubkey: &[u8; 32], ticket: &SessionTicket) -> bool {
    verify_signature(authority_pubkey, &ticket.signing_bytes(), &ticket.sig.0)
}

/// 校验一段消息的签名；公钥不合法或签名不符都返回 `false`。
pub fn verify_signature(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    key.verify(message, &EdSignature::from_bytes(signature))
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ticket() -> SessionTicket {
        SessionTicket {
            uuid: radionoise_wire::messages::PlayerId([7; 16]),
            room_id: radionoise_wire::messages::RoomId([3; 16]),
            epoch: 1,
            session_pubkey: SessionKeys::from_seed([9; 32]).public_key(),
            expires_at: 1_900_000_000_000,
            caps: radionoise_wire::messages::CapabilityBitmap::HOST,
            sig: Signature([0; 64]),
        }
    }

    #[test]
    fn signed_ticket_verifies_and_tampering_fails() {
        let authority = SessionKeys::from_seed([1; 32]);
        let mut ticket = ticket();
        sign_ticket(&authority, &mut ticket);
        assert!(verify_ticket(&authority.public_key(), &ticket));
        let other = SessionKeys::from_seed([2; 32]);
        assert!(!verify_ticket(&other.public_key(), &ticket));

        let mut tampered = ticket.clone();
        tampered.epoch += 1;
        assert!(!verify_ticket(&authority.public_key(), &tampered));
        let mut tampered = ticket.clone();
        tampered.session_pubkey[0] ^= 0x01;
        assert!(!verify_ticket(&authority.public_key(), &tampered));
        let mut tampered = ticket;
        tampered.sig.0[0] ^= 0x01;
        assert!(!verify_ticket(&authority.public_key(), &tampered));
    }

    #[test]
    fn signature_roundtrip_and_bad_key() {
        let keys = SessionKeys::from_seed([5; 32]);
        let message = b"peer nonce";
        let signature = keys.sign(message);
        assert!(verify_signature(&keys.public_key(), message, &signature));
        assert!(!verify_signature(&keys.public_key(), b"other nonce", &signature));
        assert!(!verify_signature(&[0; 32], message, &signature));
    }
}
