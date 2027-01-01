//! C1 对等握手：双方交换票据与随机数，用各自的会话密钥互相签名。
//!
//! 发起方发 `PEER_HELLO`，应答方回 `PEER_ACCEPT`，发起方再发 `PEER_CONFIRM`。两条票据都用本机
//! 从权威 `HELLO_ACK` 拿到的公钥验签；签名覆盖对方的随机数，重放旧握手过不了最后一步。

use radionoise_wire::messages::{PeerAccept, PeerConfirm, PeerHello, SessionTicket, Signature};

use crate::host::Host;
use crate::ticket::{SessionKeys, verify_signature, verify_ticket};

/// 握手失败的原因。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthError {
    /// 票据签名对不上权威公钥，或票据里的会话公钥与自己的密钥不符。
    Ticket,
    /// 两张票据不在同一个房间。
    Room,
    /// 票据已过期。
    Expired,
    /// 随机数签名对不上会话公钥。
    Signature,
    /// 消息顺序不对。
    Stage,
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ticket => write!(f, "票据校验失败"),
            Self::Room => write!(f, "票据不在同一个房间"),
            Self::Expired => write!(f, "票据已过期"),
            Self::Signature => write!(f, "随机数签名不符"),
            Self::Stage => write!(f, "握手消息顺序不对"),
        }
    }
}

impl std::error::Error for AuthError {}

/// 校验对方票据时允许的时钟偏差：本机时间比 `expires_at` 晚这么多以内还算有效。
pub const TICKET_SKEW_MS: u64 = 30_000;

const HELLO_DOMAIN: &[u8] = b"radionoise-c1-hello\0";
const ACCEPT_DOMAIN: &[u8] = b"radionoise-c1-accept\0";
const CONFIRM_DOMAIN: &[u8] = b"radionoise-c1-confirm\0";

fn hello_bytes(nonce: &[u8; 32]) -> Vec<u8> {
    let mut out = HELLO_DOMAIN.to_vec();
    out.extend_from_slice(nonce);
    out
}

fn accept_bytes(initiator: &[u8; 32], responder: &[u8; 32]) -> Vec<u8> {
    let mut out = ACCEPT_DOMAIN.to_vec();
    out.extend_from_slice(initiator);
    out.extend_from_slice(responder);
    out
}

fn confirm_bytes(initiator: &[u8; 32], responder: &[u8; 32]) -> Vec<u8> {
    let mut out = CONFIRM_DOMAIN.to_vec();
    out.extend_from_slice(initiator);
    out.extend_from_slice(responder);
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// 还没开始。
    Hello,
    /// 发起方已发 HELLO，等 ACCEPT。
    Accept,
    /// 应答方已回 ACCEPT，等 CONFIRM。
    Confirm,
    /// 双方都验过对方。
    Ready,
}

/// 握手一方的状态机。发起方依次调 `start`、`confirm`；应答方调 `answer`、`finish`。
pub struct PeerHandshake {
    ticket: SessionTicket,
    keys: SessionKeys,
    authority_pubkey: [u8; 32],
    own_nonce: Option<[u8; 32]>,
    peer_ticket: Option<SessionTicket>,
    peer_nonce: Option<[u8; 32]>,
    stage: Stage,
    hello: Option<PeerHello>,
    accept: Option<PeerAccept>,
    sent_confirm: Option<PeerConfirm>,
}

impl PeerHandshake {
    /// 用自己的密钥与票据建立状态机，先核对票据签名与票据里的会话公钥。
    pub fn new(
        keys: SessionKeys,
        ticket: SessionTicket,
        authority_pubkey: [u8; 32],
    ) -> Result<Self, AuthError> {
        if ticket.session_pubkey != keys.public_key()
            || !verify_ticket(&authority_pubkey, &ticket)
        {
            return Err(AuthError::Ticket);
        }
        Ok(Self {
            ticket,
            keys,
            authority_pubkey,
            own_nonce: None,
            peer_ticket: None,
            peer_nonce: None,
            stage: Stage::Hello,
            hello: None,
            accept: None,
            sent_confirm: None,
        })
    }

    pub fn is_ready(&self) -> bool {
        self.stage == Stage::Ready
    }

    /// 对方的票据；握完手才有。
    pub fn peer_ticket(&self) -> Option<&SessionTicket> {
        self.peer_ticket.as_ref()
    }

    pub fn peer_session_pubkey(&self) -> Option<[u8; 32]> {
        self.peer_ticket.as_ref().map(|ticket| ticket.session_pubkey)
    }

    /// 发起方：生成随机数并出 `PEER_HELLO`。
    pub fn start(&mut self, host: &mut impl Host) -> Result<PeerHello, AuthError> {
        if self.stage != Stage::Hello {
            return Err(AuthError::Stage);
        }
        let mut nonce = [0u8; 32];
        host.random(&mut nonce);
        let sig = Signature(self.keys.sign(&hello_bytes(&nonce)));
        let hello = PeerHello {
            ticket: self.ticket.clone(),
            nonce,
            sig,
        };
        self.own_nonce = Some(nonce);
        self.hello = Some(hello.clone());
        self.stage = Stage::Accept;
        Ok(hello)
    }

    /// 应答方：校验 `PEER_HELLO`，生成自己的随机数并出 `PEER_ACCEPT`。同一个 `PEER_HELLO`
    /// 重发时回同一份 `PEER_ACCEPT`。
    pub fn answer(
        &mut self,
        host: &mut impl Host,
        hello: &PeerHello,
        now_ms: u64,
    ) -> Result<PeerAccept, AuthError> {
        if self.stage == Stage::Confirm {
            if self.hello.as_ref() == Some(hello)
                && let Some(accept) = &self.accept
            {
                return Ok(accept.clone());
            }
            return Err(AuthError::Stage);
        }
        if self.stage != Stage::Hello {
            return Err(AuthError::Stage);
        }
        self.check_ticket(&hello.ticket, now_ms)?;
        if !verify_signature(
            &hello.ticket.session_pubkey,
            &hello_bytes(&hello.nonce),
            &hello.sig.0,
        ) {
            return Err(AuthError::Signature);
        }
        let mut nonce = [0u8; 32];
        host.random(&mut nonce);
        let sig = Signature(self.keys.sign(&accept_bytes(&hello.nonce, &nonce)));
        let accept = PeerAccept {
            ticket: self.ticket.clone(),
            nonce,
            sig,
        };
        self.own_nonce = Some(nonce);
        self.peer_ticket = Some(hello.ticket.clone());
        self.peer_nonce = Some(hello.nonce);
        self.hello = Some(hello.clone());
        self.accept = Some(accept.clone());
        self.stage = Stage::Confirm;
        Ok(accept)
    }

    /// 发起方：校验 `PEER_ACCEPT` 并出 `PEER_CONFIRM`。同一个 `PEER_ACCEPT` 重发时回同一份
    /// 确认。
    pub fn confirm(&mut self, accept: &PeerAccept, now_ms: u64) -> Result<PeerConfirm, AuthError> {
        if self.stage == Stage::Ready {
            if self.accept.as_ref() == Some(accept)
                && let Some(confirm) = &self.sent_confirm
            {
                return Ok(confirm.clone());
            }
            return Err(AuthError::Stage);
        }
        if self.stage != Stage::Accept {
            return Err(AuthError::Stage);
        }
        let Some(own_nonce) = self.own_nonce else {
            return Err(AuthError::Stage);
        };
        self.check_ticket(&accept.ticket, now_ms)?;
        if !verify_signature(
            &accept.ticket.session_pubkey,
            &accept_bytes(&own_nonce, &accept.nonce),
            &accept.sig.0,
        ) {
            return Err(AuthError::Signature);
        }
        let sig = Signature(self.keys.sign(&confirm_bytes(&own_nonce, &accept.nonce)));
        let confirm = PeerConfirm { sig };
        self.peer_ticket = Some(accept.ticket.clone());
        self.peer_nonce = Some(accept.nonce);
        self.accept = Some(accept.clone());
        self.sent_confirm = Some(confirm.clone());
        self.stage = Stage::Ready;
        Ok(confirm)
    }

    /// 应答方：校验 `PEER_CONFIRM`，握手完成。
    pub fn finish(&mut self, confirm: &PeerConfirm) -> Result<(), AuthError> {
        if self.stage == Stage::Ready {
            return Ok(());
        }
        if self.stage != Stage::Confirm {
            return Err(AuthError::Stage);
        }
        let (Some(hello_nonce), Some(own_nonce)) = (self.peer_nonce, self.own_nonce) else {
            return Err(AuthError::Stage);
        };
        let Some(peer) = &self.peer_ticket else {
            return Err(AuthError::Stage);
        };
        if !verify_signature(
            &peer.session_pubkey,
            &confirm_bytes(&hello_nonce, &own_nonce),
            &confirm.sig.0,
        ) {
            return Err(AuthError::Signature);
        }
        self.stage = Stage::Ready;
        Ok(())
    }

    fn check_ticket(&self, ticket: &SessionTicket, now_ms: u64) -> Result<(), AuthError> {
        if !verify_ticket(&self.authority_pubkey, ticket) {
            return Err(AuthError::Ticket);
        }
        if ticket.room_id != self.ticket.room_id {
            return Err(AuthError::Room);
        }
        if ticket.expires_at < 0
            || now_ms > (ticket.expires_at as u64).saturating_add(TICKET_SKEW_MS)
        {
            return Err(AuthError::Expired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use radionoise_wire::messages::{CapabilityBitmap, PlayerId, RoomId};

    use crate::mock::MockHost;
    use crate::ticket::sign_ticket;

    const ROOM: [u8; 16] = [7; 16];
    const NOW: u64 = 5_000;
    const EXPIRES: i64 = 10_000;

    fn authority() -> SessionKeys {
        SessionKeys::from_seed([0x11; 32])
    }

    fn keys(seed: u8) -> SessionKeys {
        SessionKeys::from_seed([seed; 32])
    }

    fn ticket_for(authority: &SessionKeys, seed: u8, room: [u8; 16]) -> SessionTicket {
        let keys = keys(seed);
        let mut ticket = SessionTicket {
            uuid: PlayerId([keys.public_key()[0]; 16]),
            room_id: RoomId(room),
            epoch: 1,
            session_pubkey: keys.public_key(),
            expires_at: EXPIRES,
            caps: CapabilityBitmap::HOST,
            sig: Signature([0; 64]),
        };
        sign_ticket(authority, &mut ticket);
        ticket
    }

    fn side(authority: &SessionKeys, seed: u8) -> PeerHandshake {
        PeerHandshake::new(
            keys(seed),
            ticket_for(authority, seed, ROOM),
            authority.public_key(),
        )
        .expect("handshake")
    }

    #[test]
    fn three_messages_authenticate_both_sides() {
        let authority = authority();
        let mut initiator = side(&authority, 1);
        let mut responder = side(&authority, 2);
        let mut initiator_host = MockHost::default();
        let mut responder_host = MockHost::default();

        let hello = initiator.start(&mut initiator_host).unwrap();
        let accept = responder
            .answer(&mut responder_host, &hello, NOW)
            .unwrap();
        let confirm = initiator.confirm(&accept, NOW).unwrap();
        responder.finish(&confirm).unwrap();

        assert!(initiator.is_ready() && responder.is_ready());
        assert_eq!(
            initiator.peer_session_pubkey(),
            Some(keys(2).public_key())
        );
        assert_eq!(
            responder.peer_session_pubkey(),
            Some(keys(1).public_key())
        );
        assert_eq!(
            initiator.peer_ticket().map(|ticket| ticket.uuid),
            Some(PlayerId([keys(2).public_key()[0]; 16]))
        );
    }

    #[test]
    fn repeated_messages_get_the_same_reply() {
        let authority = authority();
        let mut initiator = side(&authority, 1);
        let mut responder = side(&authority, 2);
        let mut initiator_host = MockHost::default();
        let mut responder_host = MockHost::default();

        let hello = initiator.start(&mut initiator_host).unwrap();
        let accept = responder
            .answer(&mut responder_host, &hello, NOW)
            .unwrap();
        assert_eq!(
            responder
                .answer(&mut responder_host, &hello, NOW)
                .unwrap(),
            accept
        );
        let confirm = initiator.confirm(&accept, NOW).unwrap();
        assert_eq!(initiator.confirm(&accept, NOW).unwrap(), confirm);
        responder.finish(&confirm).unwrap();
        assert!(responder.finish(&confirm).is_ok());
    }

    #[test]
    fn bad_tickets_are_rejected_at_each_step() {
        let authority = authority();

        // 另一个房间的票据。
        let mut initiator = side(&authority, 1);
        let mut responder = PeerHandshake::new(
            keys(2),
            ticket_for(&authority, 2, ROOM),
            authority.public_key(),
        )
        .unwrap();
        let mut initiator_host = MockHost::default();
        let mut responder_host = MockHost::default();
        let hello = initiator.start(&mut initiator_host).unwrap();
        let mut other_room = hello.clone();
        other_room.ticket = ticket_for(&authority, 1, [8; 16]);
        assert_eq!(
            responder.answer(&mut responder_host, &other_room, NOW).unwrap_err(),
            AuthError::Room
        );

        // 超过到期时刻加时钟偏差余量才算过期；刚好在余量边上还能握手。
        assert_eq!(
            responder
                .answer(
                    &mut responder_host,
                    &hello,
                    EXPIRES as u64 + TICKET_SKEW_MS + 1
                )
                .unwrap_err(),
            AuthError::Expired
        );

        // 票据字段被改。
        let mut tampered_ticket = hello.clone();
        tampered_ticket.ticket.epoch += 1;
        assert_eq!(
            responder
                .answer(&mut responder_host, &tampered_ticket, NOW)
                .unwrap_err(),
            AuthError::Ticket
        );

        // 随机数签名不符。
        let mut bad_sig = hello.clone();
        bad_sig.sig.0[0] ^= 0x01;
        assert_eq!(
            responder.answer(&mut responder_host, &bad_sig, NOW).unwrap_err(),
            AuthError::Signature
        );

        // 刚好在时钟偏差余量边上仍可握手。
        assert!(responder
            .answer(
                &mut responder_host,
                &hello,
                EXPIRES as u64 + TICKET_SKEW_MS
            )
            .is_ok());

        // 权威公钥不同。
        let other_authority = keys(9);
        let mut stranger = PeerHandshake::new(
            keys(2),
            ticket_for(&other_authority, 2, ROOM),
            other_authority.public_key(),
        )
        .unwrap();
        assert_eq!(
            stranger.answer(&mut responder_host, &hello, NOW).unwrap_err(),
            AuthError::Ticket
        );
    }

    #[test]
    fn out_of_order_and_forged_confirm_are_rejected() {
        let authority = authority();
        let mut initiator = side(&authority, 1);
        let mut responder = side(&authority, 2);
        let mut initiator_host = MockHost::default();
        let mut responder_host = MockHost::default();

        let accept = PeerAccept {
            ticket: ticket_for(&authority, 2, ROOM),
            nonce: [9; 32],
            sig: Signature([0; 64]),
        };
        assert_eq!(
            initiator.confirm(&accept, NOW).unwrap_err(),
            AuthError::Stage
        );
        assert_eq!(
            responder.finish(&PeerConfirm {
                sig: Signature([0; 64])
            }),
            Err(AuthError::Stage)
        );

        let hello = initiator.start(&mut initiator_host).unwrap();
        assert_eq!(
            initiator
                .answer(&mut initiator_host, &hello, NOW)
                .unwrap_err(),
            AuthError::Stage
        );
        let accept = responder
            .answer(&mut responder_host, &hello, NOW)
            .unwrap();
        // 由别的密钥签的确认。
        let forged = PeerConfirm {
            sig: Signature(keys(5).sign(&confirm_bytes(&hello.nonce, &accept.nonce))),
        };
        assert_eq!(responder.finish(&forged), Err(AuthError::Signature));
        assert!(!responder.is_ready());
    }
}
