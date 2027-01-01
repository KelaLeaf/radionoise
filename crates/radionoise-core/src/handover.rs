//! 边界实体交接：发送方冻结实体直到收到确认并提交，接收方暂存状态直到提交落地。
//! 接管后的补 tick 数有硬上限，空窗再长也不会一次跑一大段逻辑。

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use radionoise_wire::messages::{
    EntityId, Epoch, HandoverCommit, HandoverPrepare, HandoverReady,
};

/// 接管时最多补的 tick 数。
pub const MAX_CATCHUP_TICKS: u8 = 2;

/// 发送方挂起的交接。实体在发出提交前保持冻结。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outgoing {
    pub state: Vec<u8>,
    pub from_epoch: Epoch,
    pub to_epoch: Epoch,
    /// 发出 PREPARE 时的 tick，调用方据此处理超时。
    pub prepared_tick: u64,
}

/// 接收方暂存的交接。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Incoming {
    pub from_epoch: Epoch,
    pub to_epoch: Epoch,
    pub state: Vec<u8>,
    pub received_tick: u64,
}

/// 接管结果：实体状态、交接方最后 tick 与要补的 tick 数。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Adopted {
    pub entity: EntityId,
    pub state: Vec<u8>,
    pub last_tick: u64,
    pub catch_up: u8,
}

#[derive(Default)]
pub struct HandoverBook {
    outgoing: HashMap<EntityId, Outgoing>,
    incoming: HashMap<EntityId, Incoming>,
}

impl HandoverBook {
    pub fn new() -> Self {
        Self::default()
    }

    /// 发端：冻结实体并产出 PREPARE。实体已有在途交接或正被对方暂存时返回 None。
    pub fn begin_outgoing(
        &mut self,
        entity: EntityId,
        state: Vec<u8>,
        from_epoch: Epoch,
        to_epoch: Epoch,
        tick: u64,
    ) -> Option<HandoverPrepare> {
        if self.outgoing.contains_key(&entity) || self.incoming.contains_key(&entity) {
            return None;
        }
        self.outgoing.insert(
            entity,
            Outgoing {
                state: state.clone(),
                from_epoch,
                to_epoch,
                prepared_tick: tick,
            },
        );
        Some(HandoverPrepare {
            entity,
            state,
            from_epoch,
            to_epoch,
        })
    }

    /// 发端：收到 READY 后交出最终状态与最后 tick，产出 COMMIT。epoch 对不上、实体没有在途交接或还没到 READY 时返回 None。
    pub fn on_ready(
        &mut self,
        ready: &HandoverReady,
        final_state: Vec<u8>,
        last_tick: u64,
    ) -> Option<HandoverCommit> {
        let outgoing = self.outgoing.get(&ready.entity)?;
        if outgoing.to_epoch != ready.to_epoch {
            return None;
        }
        self.outgoing.remove(&ready.entity)?;
        Some(HandoverCommit {
            entity: ready.entity,
            final_state,
            last_tick,
            to_epoch: ready.to_epoch,
        })
    }

    /// 收端：暂存状态并产出 READY。同一轮重复的 PREPARE 重发 READY；epoch 不同的在途交接不覆盖。
    pub fn on_prepare(&mut self, prepare: &HandoverPrepare, tick: u64) -> Option<HandoverReady> {
        if self.outgoing.contains_key(&prepare.entity) {
            return None;
        }
        match self.incoming.get(&prepare.entity) {
            Some(incoming) => {
                if incoming.from_epoch == prepare.from_epoch
                    && incoming.to_epoch == prepare.to_epoch
                {
                    Some(HandoverReady {
                        entity: prepare.entity,
                        to_epoch: prepare.to_epoch,
                    })
                } else {
                    None
                }
            }
            None => {
                self.incoming.insert(
                    prepare.entity,
                    Incoming {
                        from_epoch: prepare.from_epoch,
                        to_epoch: prepare.to_epoch,
                        state: prepare.state.clone(),
                        received_tick: tick,
                    },
                );
                Some(HandoverReady {
                    entity: prepare.entity,
                    to_epoch: prepare.to_epoch,
                })
            }
        }
    }

    /// 收端：提交落地后接管实体。epoch 对不上、没有暂存或重复提交返回 None。
    /// `catch_up` 是当前 tick 与 `last_tick` 之差，超过 `MAX_CATCHUP_TICKS` 时取上限。
    pub fn on_commit(&mut self, commit: &HandoverCommit, tick: u64) -> Option<Adopted> {
        let incoming = self.incoming.get(&commit.entity)?;
        if incoming.to_epoch != commit.to_epoch {
            return None;
        }
        self.incoming.remove(&commit.entity)?;
        let catch_up = tick
            .saturating_sub(commit.last_tick)
            .min(MAX_CATCHUP_TICKS as u64) as u8;
        Some(Adopted {
            entity: commit.entity,
            state: commit.final_state.clone(),
            last_tick: commit.last_tick,
            catch_up,
        })
    }

    /// 放弃发端交接，解冻实体。
    pub fn cancel_outgoing(&mut self, entity: EntityId) -> bool {
        self.outgoing.remove(&entity).is_some()
    }

    /// 放弃收端暂存，丢弃收到的状态。
    pub fn cancel_incoming(&mut self, entity: EntityId) -> bool {
        self.incoming.remove(&entity).is_some()
    }

    /// 实体当前是否处于冻结：在途发端或已暂存收端。
    pub fn frozen(&self, entity: EntityId) -> bool {
        self.outgoing.contains_key(&entity) || self.incoming.contains_key(&entity)
    }

    pub fn outgoing(&self, entity: EntityId) -> Option<&Outgoing> {
        self.outgoing.get(&entity)
    }

    pub fn incoming(&self, entity: EntityId) -> Option<&Incoming> {
        self.incoming.get(&entity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entity() -> EntityId {
        EntityId([0x51; 16])
    }

    #[test]
    fn handoff_freezes_both_sides_until_commit() {
        let entity = entity();
        let mut sender = HandoverBook::new();
        let mut receiver = HandoverBook::new();
        let prepare = sender
            .begin_outgoing(entity, vec![1, 2, 3], 4, 5, 100)
            .unwrap();
        assert!(sender.frozen(entity));
        assert!(sender.outgoing(entity).is_some());
        assert!(sender.begin_outgoing(entity, vec![], 4, 5, 101).is_none());

        let ready = receiver.on_prepare(&prepare, 100).unwrap();
        assert_eq!(ready.entity, entity);
        assert_eq!(ready.to_epoch, 5);
        assert!(receiver.frozen(entity));
        assert_eq!(receiver.incoming(entity).unwrap().state, vec![1, 2, 3]);
        // 同一轮重复的 PREPARE 重发 READY，不覆盖暂存状态。
        let again = receiver.on_prepare(&prepare, 101).unwrap();
        assert_eq!(again, ready);

        let commit = sender.on_ready(&ready, vec![4, 5, 6], 102).unwrap();
        assert_eq!(commit.final_state, vec![4, 5, 6]);
        assert_eq!(commit.last_tick, 102);
        assert_eq!(commit.to_epoch, 5);
        assert!(!sender.frozen(entity));
        assert!(receiver.frozen(entity));

        let adopted = receiver.on_commit(&commit, 102).unwrap();
        assert_eq!(adopted.entity, entity);
        assert_eq!(adopted.state, vec![4, 5, 6]);
        assert_eq!(adopted.last_tick, 102);
        assert_eq!(adopted.catch_up, 0);
        assert!(!receiver.frozen(entity));
        // 重复提交不再接管。
        assert!(receiver.on_commit(&commit, 102).is_none());
    }

    #[test]
    fn catch_up_is_capped() {
        let entity = entity();
        let mut sender = HandoverBook::new();
        let mut receiver = HandoverBook::new();
        let prepare = sender.begin_outgoing(entity, vec![1], 1, 2, 10).unwrap();
        let ready = receiver.on_prepare(&prepare, 10).unwrap();
        let commit = sender.on_ready(&ready, vec![2], 10).unwrap();

        let adopted = receiver.on_commit(&commit, 900).unwrap();
        assert_eq!(adopted.catch_up, MAX_CATCHUP_TICKS);
        // 对端时钟比本机新时不补 tick。
        assert_eq!(receiver.on_commit(&commit, 900), None);

        let mut receiver = HandoverBook::new();
        receiver.on_prepare(&prepare, 10).unwrap();
        let adopted = receiver.on_commit(&commit, 5).unwrap();
        assert_eq!(adopted.catch_up, 0);
    }

    #[test]
    fn mismatched_epochs_and_unknown_entities_are_ignored() {
        let entity = entity();
        let mut sender = HandoverBook::new();
        let mut receiver = HandoverBook::new();
        let prepare = sender.begin_outgoing(entity, vec![1], 1, 2, 10).unwrap();
        receiver.on_prepare(&prepare, 10).unwrap();

        let wrong_ready = HandoverReady {
            entity,
            to_epoch: 9,
        };
        assert!(sender.on_ready(&wrong_ready, vec![], 11).is_none());
        assert!(sender.frozen(entity));
        // 对的 READY 之后，错误的提交 epoch 不接管。
        let ready = HandoverReady {
            entity,
            to_epoch: 2,
        };
        let commit = sender.on_ready(&ready, vec![2], 11).unwrap();
        let wrong_commit = HandoverCommit {
            to_epoch: 9,
            ..commit.clone()
        };
        assert!(receiver.on_commit(&wrong_commit, 11).is_none());
        assert!(receiver.frozen(entity));
        assert!(receiver.on_commit(&commit, 11).is_some());

        // 没有在途交接的实体也拒绝。
        let other = EntityId([0x99; 16]);
        assert!(
            sender
                .on_ready(&HandoverReady { entity: other, to_epoch: 2 }, vec![], 1)
                .is_none()
        );
        assert!(receiver.on_commit(&HandoverCommit {
            entity: other,
            final_state: vec![],
            last_tick: 1,
            to_epoch: 2,
        }, 2).is_none());
    }

    #[test]
    fn cancel_unfreezes_and_discards_staged_state() {
        let entity = entity();
        let mut sender = HandoverBook::new();
        let mut receiver = HandoverBook::new();
        let prepare = sender.begin_outgoing(entity, vec![1], 1, 2, 10).unwrap();
        let ready = receiver.on_prepare(&prepare, 10).unwrap();
        assert!(receiver.cancel_incoming(entity));
        assert!(!receiver.frozen(entity));
        assert_eq!(receiver.on_prepare(&prepare, 11).unwrap(), ready);

        assert!(sender.cancel_outgoing(entity));
        assert!(!sender.frozen(entity));
        assert!(sender.on_ready(&ready, vec![2], 12).is_none());
    }

    #[test]
    fn one_side_does_not_hand_off_and_stage_the_same_entity_at_once() {
        let entity = entity();
        let mut book = HandoverBook::new();
        book.begin_outgoing(entity, vec![1], 1, 2, 10).unwrap();
        let prepare = HandoverPrepare {
            entity,
            state: vec![9],
            from_epoch: 2,
            to_epoch: 3,
        };
        assert!(book.on_prepare(&prepare, 10).is_none());

        let mut book = HandoverBook::new();
        book.on_prepare(&prepare, 10).unwrap();
        assert!(book.begin_outgoing(entity, vec![1], 3, 4, 10).is_none());
    }
}
