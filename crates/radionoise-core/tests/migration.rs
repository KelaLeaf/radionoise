//! P2 迁移—回迁：两个节点轮流拥有一个区域 100 次，验证 tick 连续、区块里的物品
//! 不丢不复制、边界实体只在一方、旧 epoch 的状态增量被拒。

use std::collections::HashMap;

use radionoise_core::cache::sha256;
use radionoise_core::{HandoverBook, RegionOwner, RegionState, StateError};
use radionoise_wire::checkpoint::{ChunkPos, TreeEntry};
use radionoise_wire::digest;
use radionoise_wire::messages::{
    BlobId, EntityId, PlayerId, RegionKey, Signature, StateDelta,
};

const MIGRATIONS: usize = 100;
const INITIAL_ITEMS: u32 = 10;
const INITIAL_ENTITY: u32 = 7;

fn encode_items(items: u32, tick: u64) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(12);
    bytes.extend_from_slice(&items.to_le_bytes());
    bytes.extend_from_slice(&tick.to_le_bytes());
    bytes
}

fn decode_items(blob: &[u8]) -> (u32, u64) {
    let items = u32::from_le_bytes(blob[0..4].try_into().unwrap());
    let tick = u64::from_le_bytes(blob[4..12].try_into().unwrap());
    (items, tick)
}

fn store(blobs: &mut HashMap<BlobId, Vec<u8>>, content: Vec<u8>) -> BlobId {
    let id = BlobId(sha256(&content));
    blobs.insert(id, content);
    id
}

fn chunk_state(items: u32) -> [u8; 32] {
    digest::block_hash(items, 0, 64, 0)
}

fn bump_entity(state: &[u8]) -> Vec<u8> {
    let value = u32::from_le_bytes(state[0..4].try_into().unwrap()) + 1;
    value.to_le_bytes().to_vec()
}

fn region_hash(entries: &[TreeEntry]) -> [u8; 32] {
    digest::region_digest(
        entries
            .iter()
            .map(|entry| (entry.chunk.x, entry.chunk.z, entry.state)),
    )
}

#[test]
fn two_nodes_migrate_a_region_one_hundred_times_without_duplicates_or_loss() {
    let region = RegionKey { x: 0, z: 0 };
    let chunk = ChunkPos { x: 0, z: 0 };
    let entity = EntityId([0x42; 16]);

    let mut blobs: HashMap<BlobId, Vec<u8>> = HashMap::new();
    let mut last_checkpoint: Option<BlobId> = None;
    let mut epoch = 1u64;
    let mut tick = 0u64;
    let mut items = INITIAL_ITEMS;
    let mut total_ticks = 0u64;

    let first_blob = store(&mut blobs, encode_items(items, tick));
    let entries = vec![TreeEntry {
        chunk,
        blob: first_blob,
        state: chunk_state(items),
    }];
    let mut owner = RegionOwner::from_entries(region, epoch, tick, &entries);
    let mut subscriber = RegionState::from_entries(region, epoch, tick, &entries);

    // 边界实体：只在一方，交接期间冻结。
    let mut books = [HandoverBook::new(), HandoverBook::new()];
    let mut holder = 0usize;
    let mut entity_state: [Option<Vec<u8>>; 2] = [
        Some(INITIAL_ENTITY.to_le_bytes().to_vec()),
        None,
    ];
    let mut entity_ticks = 0u64;
    let mut catchup_ticks = 0u64;

    for migration in 0..MIGRATIONS {
        assert_eq!(holder, migration % 2);
        let other = 1 - holder;

        // 当前所有者跑几个 tick，每个 tick 给区块里的物品 +1，并同步给订阅方。
        for _ in 0..(migration % 3) + 1 {
            tick += 1;
            total_ticks += 1;
            items += 1;
            assert!(owner.set_tick(tick));
            let blob = store(&mut blobs, encode_items(items, tick));
            assert!(owner.set_chunk(chunk, blob, chunk_state(items)));
            let delta = owner.next_delta().expect("tick advanced");
            subscriber
                .apply_delta(&delta)
                .expect("subscriber applies the delta");

            // 实体随区域 tick 一起变化。
            let current = entity_state[holder].as_ref().expect("holder has the entity");
            entity_state[holder] = Some(bump_entity(current));
            entity_ticks += 1;
        }
        assert_eq!(subscriber.tick(), owner.tick());
        let live = owner.chunk(chunk).unwrap();
        assert_eq!(subscriber.chunk(chunk), Some(live));
        let (stored_items, stored_tick) = decode_items(&blobs[&live.blob]);
        assert_eq!((stored_items, stored_tick), (items, tick));

        // 发布检查点与 tree，交给对方。
        let tree = owner.tree();
        let state_hash = region_hash(&tree.chunks);
        let parents: Vec<BlobId> = last_checkpoint.into_iter().collect();
        let (checkpoint, published_tree) = owner
            .checkpoint(
                parents,
                state_hash,
                PlayerId([migration as u8; 16]),
                [0; 32],
                1_900_000_000_000 + tick,
                Signature([0; 64]),
            )
            .unwrap();
        assert_eq!(checkpoint.region, region);
        assert_eq!(checkpoint.epoch, epoch);
        assert_eq!(checkpoint.tick, tick);
        assert_eq!(checkpoint.tree, published_tree.id().unwrap());
        assert_eq!(
            checkpoint.parents,
            last_checkpoint.into_iter().collect::<Vec<_>>()
        );
        let checkpoint_bytes = checkpoint.to_bytes().unwrap();
        assert_eq!(BlobId(sha256(&checkpoint_bytes)), checkpoint.id().unwrap());
        last_checkpoint = Some(checkpoint.id().unwrap());

        // 新所有者与订阅方都以检查点的 tree 为基线，epoch +1。
        epoch += 1;
        owner = RegionOwner::from_entries(region, epoch, checkpoint.tick, &published_tree.chunks);
        subscriber =
            RegionState::from_entries(region, epoch, checkpoint.tick, &published_tree.chunks);
        assert_eq!(owner.tick(), tick);
        assert_eq!(subscriber.tick(), tick);
        assert_eq!(owner.chunk(chunk), Some(live));

        // 旧 epoch 的增量被拒（fencing）。
        let stale = StateDelta {
            region,
            epoch: epoch - 1,
            from_tick: tick,
            to_tick: tick + 1,
            changes: vec![TreeEntry {
                chunk,
                blob: live.blob,
                state: live.state,
            }],
        };
        assert!(matches!(
            subscriber.apply_delta(&stale),
            Err(StateError::EpochMismatch { .. })
        ));
        assert_eq!(subscriber.tick(), tick);

        // 边界实体交接：发送方冻结，收方暂时只接收 READY，提交后才接管。
        let state = entity_state[holder].clone().expect("holder has the entity");
        let prepare = books[holder]
            .begin_outgoing(entity, state.clone(), epoch - 1, epoch, tick)
            .expect("begin handoff");
        assert!(books[holder].frozen(entity));
        let ready = books[other]
            .on_prepare(&prepare, tick)
            .expect("receiver stages the entity");
        assert!(books[other].frozen(entity));
        let commit = books[holder]
            .on_ready(&ready, state, tick)
            .expect("sender commits");
        assert_eq!(commit.to_epoch, epoch);
        assert_eq!(commit.last_tick, tick);
        let adopted = books[other]
            .on_commit(&commit, tick + 1)
            .expect("receiver adopts");
        assert!(adopted.catch_up <= 2);
        let mut adopted_state = adopted.state;
        for _ in 0..adopted.catch_up {
            adopted_state = bump_entity(&adopted_state);
            entity_ticks += 1;
            catchup_ticks += 1;
        }
        entity_state[holder] = None;
        entity_state[other] = Some(adopted_state);
        holder = other;

        // 任何时刻都只有一方持有实体；状态里的计数与总 tick 对得上。
        assert_eq!(
            entity_state.iter().filter(|state| state.is_some()).count(),
            1
        );
        let current = entity_state[holder].as_ref().unwrap();
        let count = u32::from_le_bytes(current[0..4].try_into().unwrap());
        assert_eq!(count, INITIAL_ENTITY + entity_ticks as u32);
        assert!(!books[holder].frozen(entity));

        // 当前区块状态与总 tick、物品数一致。
        let (live_items, live_tick) = decode_items(&blobs[&owner.chunk(chunk).unwrap().blob]);
        assert_eq!(live_tick, tick);
        assert_eq!(live_items, INITIAL_ITEMS + total_ticks as u32);
        assert_eq!(items, live_items);
        assert_eq!(total_ticks, tick);
    }

    // 回迁后仍是新所有者拥有区域，物品数与实体数守恒。
    assert_eq!(holder, MIGRATIONS % 2);
    let (live_items, live_tick) = decode_items(&blobs[&owner.chunk(chunk).unwrap().blob]);
    assert_eq!(live_tick, total_ticks);
    assert_eq!(live_items, INITIAL_ITEMS + total_ticks as u32);
    let current = entity_state[holder].as_ref().unwrap();
    let count = u32::from_le_bytes(current[0..4].try_into().unwrap());
    assert_eq!(count, INITIAL_ENTITY + entity_ticks as u32);
    assert_eq!(entity_ticks, total_ticks + catchup_ticks);
    assert!(last_checkpoint.is_some());
}
