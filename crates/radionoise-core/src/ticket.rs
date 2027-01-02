//! 会话密钥与票据签名（ed25519）。
//!
//! 权威用一把进程内的密钥给每张 `SessionTicket` 签名，公钥随 `HELLO_ACK` 交给加入方。加入方
//! 在会话里用自己这次生成的密钥签对等握手里的随机数，公钥写进票据的 `session_pubkey`。

use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, Verifier, VerifyingKey};
use radionoise_wire::checkpoint::Checkpoint;
use radionoise_wire::messages::{SessionTicket, Signature};

/// 长期身份绑定声明的前缀：长期私钥签这次会话公钥，证明两把密钥属于同一方。
const IDENTITY_BIND_DOMAIN: &[u8] = b"radionoise-longterm-bind\0";

/// 长期身份对会话公钥的绑定声明字节。
pub fn identity_bind_bytes(session_pubkey: &[u8; 32]) -> Vec<u8> {
    let mut out = IDENTITY_BIND_DOMAIN.to_vec();
    out.extend_from_slice(session_pubkey);
    out
}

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

    /// 用长期身份私钥签这次会话的公钥。
    pub fn sign_identity_bind(&self, session_pubkey: &[u8; 32]) -> Signature {
        Signature(self.sign(&identity_bind_bytes(session_pubkey)))
    }

    /// 用长期身份私钥签检查点（覆盖除 `sig` 外的字段）。
    pub fn sign_checkpoint(&self, checkpoint: &Checkpoint) -> Signature {
        Signature(self.sign(&checkpoint.signing_bytes()))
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

/// 校验长期身份对这次会话公钥的绑定声明。
pub fn verify_identity_bind(
    identity_pubkey: &[u8; 32],
    session_pubkey: &[u8; 32],
    proof: &Signature,
) -> bool {
    verify_signature(identity_pubkey, &identity_bind_bytes(session_pubkey), &proof.0)
}

/// 用检查点内置的作者公钥验它的签名。
pub fn verify_checkpoint_author(checkpoint: &Checkpoint) -> bool {
    verify_checkpoint(&checkpoint.author_pubkey, checkpoint)
}

/// 用作者的长期公钥验检查点签名。
pub fn verify_checkpoint(identity_pubkey: &[u8; 32], checkpoint: &Checkpoint) -> bool {
    verify_signature(
        identity_pubkey,
        &checkpoint.signing_bytes(),
        &checkpoint.sig.0,
    )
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
    fn identity_bind_and_checkpoint_signatures_verify_with_the_public_key() {
        let session = SessionKeys::from_seed([0x21; 32]);
        let identity = SessionKeys::from_seed([0x42; 32]);
        let proof = identity.sign_identity_bind(&session.public_key());
        assert!(verify_identity_bind(
            &identity.public_key(),
            &session.public_key(),
            &proof
        ));
        assert!(!verify_identity_bind(
            &identity.public_key(),
            &SessionKeys::from_seed([0x22; 32]).public_key(),
            &proof
        ));

        let mut checkpoint = Checkpoint {
            region: radionoise_wire::messages::RegionKey { x: 0, z: 0 },
            epoch: 1,
            tick: 40,
            parents: Vec::new(),
            tree: radionoise_wire::messages::BlobId([1; 32]),
            state_hash: [2; 32],
            created_ms: 5,
            author: radionoise_wire::messages::PlayerId([6; 16]),
            author_pubkey: [0; 32],
            sig: Signature([0; 64]),
        };
        checkpoint.author_pubkey = identity.public_key();
        checkpoint.sig = identity.sign_checkpoint(&checkpoint);
        assert!(verify_checkpoint(&identity.public_key(), &checkpoint));
        assert!(verify_checkpoint_author(&checkpoint));
        assert!(!verify_checkpoint(&session.public_key(), &checkpoint));
        let mut renamed = checkpoint.clone();
        renamed.author_pubkey = session.public_key();
        assert!(!verify_checkpoint_author(&renamed));
        checkpoint.tick += 1;
        assert!(!verify_checkpoint(&identity.public_key(), &checkpoint));
        assert!(!verify_checkpoint_author(&checkpoint));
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
