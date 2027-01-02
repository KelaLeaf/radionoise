package dev.radionoise;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import net.minecraft.client.multiplayer.ClientLevel;
import net.minecraft.world.entity.Entity;

/**
 * 边界实体适配器。本机作为区域主人时 tick 自己拥有的真实实体；实体跨进另一位玩家持有的区域，
 * 冻结后经对等通道交出，收到接管结果后在本地客户端世界建回同一实体并补上至多 2 个 tick。
 */
final class EntityAdapter {
    /** 发端等提交的 tick 上限，超时撤销交接并解冻。 */
    private static final int HANDOVER_TIMEOUT_TICKS = 200;
    private static final int REGION_BLOCKS = 128;

    private static final class Owned {
        final Entity entity;
        final byte[] id;
        final String key;
        final int regionX;
        final int regionZ;
        boolean frozen;
        boolean handingOff;
        int waitTicks;

        Owned(Entity entity, byte[] id, int regionX, int regionZ) {
            this.entity = entity;
            this.id = id;
            this.key = HexFormat.of().formatHex(id);
            this.regionX = regionX;
            this.regionZ = regionZ;
        }
    }

    private static final Map<String, Owned> OWNED = new HashMap<>();
    private static final Set<Integer> FROZEN = new HashSet<>();
    private static final java.util.concurrent.atomic.AtomicInteger LOCAL_ID =
            new java.util.concurrent.atomic.AtomicInteger();

    private EntityAdapter() {}

    static void clear() {
        OWNED.clear();
        FROZEN.clear();
    }

    /** tick 事件钩子：冻结中的实体不跑 tick。 */
    static boolean frozen(Entity entity) {
        return FROZEN.contains(entity.getId());
    }

    /** 把本机客户端世界里已有的实体登记为本机拥有的实体。 */
    static void own(Entity entity, int regionX, int regionZ) {
        byte[] id = entityId(entity);
        OWNED.put(HexFormat.of().formatHex(id), new Owned(entity, id, regionX, regionZ));
    }

    /** 每 tick：实体离开本机区域就交接；处理在途交接的完成与超时。 */
    static void tick(ClientLevel level, NativePeer peer) {
        List<String> drop = new ArrayList<>();
        for (Owned owned : new ArrayList<>(OWNED.values())) {
            try {
                if (owned.entity.isRemoved()) {
                    drop.add(owned.key);
                    continue;
                }
                if (owned.handingOff) {
                    if (pollHandover(level, peer, owned)) {
                        drop.add(owned.key);
                    }
                    continue;
                }
                int regionX = Math.floorDiv(owned.entity.getBlockX(), REGION_BLOCKS);
                int regionZ = Math.floorDiv(owned.entity.getBlockZ(), REGION_BLOCKS);
                if (regionX == owned.regionX && regionZ == owned.regionZ) {
                    continue;
                }
                NativePeer.C1Peer target = peerFor(peer, regionX, regionZ);
                if (target == null) {
                    if (!owned.frozen) {
                        freeze(owned);
                        RadionoiseMod.LOGGER.info(
                                "[radionoise] entity {} left region ({}, {}) for region ({}, {}), waiting for its owner",
                                owned.key, owned.regionX, owned.regionZ, regionX, regionZ);
                    }
                    continue;
                }
                if ((peer.c1Status() & 2) == 0) {
                    // 目标区域有主人，但 C1 链路还没连上；先停着，等链路。
                    freeze(owned);
                    continue;
                }
                beginHandover(peer, owned, regionX, regionZ);
            } catch (Throwable error) {
                RadionoiseMod.LOGGER.warn("[radionoise] entity adapter tick failed for {}", owned.key, error);
            }
        }
        for (String key : drop) {
            OWNED.remove(key);
        }
    }

    /** 取走核心交来的接管结果，在客户端世界建回实体并补 tick。 */
    static void adopt(ClientLevel level, NativePeer peer) {
        List<AdoptedEntities.Adopted> adopted;
        try {
            adopted = peer.takeAdopted();
        } catch (Throwable error) {
            RadionoiseMod.LOGGER.warn("[radionoise] cannot read adopted entities", error);
            return;
        }
        for (AdoptedEntities.Adopted entry : adopted) {
            String key = HexFormat.of().formatHex(entry.entity());
            try {
                EntityFrame.Frame frame = EntityFrame.decode(entry.state());
                Entity entity = EntityState.createEntity(frame, level);
                entity.setUUID(uuidOf(entry.entity()));
                entity.setId(nextLocalEntityId());
                level.addEntity(entity);
                int catchUp = entry.catchUp();
                RadionoiseMod.LOGGER.info(
                        "[radionoise] adopted entity {} {} at ({}, {}, {}) motion ({}, {}, {}): last_tick={}, catch_up={}, state {} bytes",
                        key, frame.type(), entity.getX(), entity.getY(), entity.getZ(),
                        entity.getDeltaMovement().x, entity.getDeltaMovement().y,
                        entity.getDeltaMovement().z, entry.lastTick(), catchUp, entry.state().length);
                for (int i = 0; i < catchUp; i++) {
                    entity.tick();
                }
                if (catchUp > 0) {
                    RadionoiseMod.LOGGER.info(
                            "[radionoise] entity {} after {} catch-up ticks is at ({}, {}, {})",
                            key, catchUp, entity.getX(), entity.getY(), entity.getZ());
                }
                int regionX = Math.floorDiv(entity.getBlockX(), REGION_BLOCKS);
                int regionZ = Math.floorDiv(entity.getBlockZ(), REGION_BLOCKS);
                OWNED.put(key, new Owned(entity, entry.entity(), regionX, regionZ));
            } catch (IOException | RuntimeException error) {
                RadionoiseMod.LOGGER.warn("[radionoise] cannot adopt entity {}: {}", key, error.getMessage());
            }
        }
    }

    private static void beginHandover(NativePeer peer, Owned owned, int regionX, int regionZ)
            throws Throwable {
        byte[] state;
        try {
            state = EntityState.encode(owned.entity);
        } catch (IOException | RuntimeException error) {
            freeze(owned);
            RadionoiseMod.LOGGER.warn("[radionoise] cannot encode entity {}: {}", owned.key, error.getMessage());
            return;
        }
        freeze(owned);
        Long epoch = peer.localEpoch(owned.regionX, owned.regionZ);
        long fromEpoch = epoch == null ? 0 : epoch;
        // 目标区域的 epoch 本机看不到；协议只要求收发两端用同一个值配对，这里拿源 epoch 加一。
        long toEpoch = fromEpoch + 1;
        NativePeer.LocalResult result = peer.handoverBegin(owned.id, state, fromEpoch, toEpoch);
        if (!result.accepted()) {
            unfreeze(owned);
            RadionoiseMod.LOGGER.warn("[radionoise] handover of entity {} was not accepted", owned.key);
            return;
        }
        owned.handingOff = true;
        owned.waitTicks = 0;
        int sent = 0;
        for (byte[] frame : result.frames()) {
            if (peer.c1Send(frame) == 1) {
                sent++;
            }
        }
        RadionoiseMod.LOGGER.info(
                "[radionoise] handover started for entity {} at ({}, {}, {}) motion ({}, {}, {}): region ({}, {}) -> ({}, {}), epoch {} -> {}, state {} bytes, {} frames sent",
                owned.key, owned.entity.getX(), owned.entity.getY(), owned.entity.getZ(),
                owned.entity.getDeltaMovement().x, owned.entity.getDeltaMovement().y,
                owned.entity.getDeltaMovement().z, owned.regionX, owned.regionZ, regionX, regionZ,
                fromEpoch, toEpoch, state.length, sent);
    }

    /** 返回是否已交出，交出的实体从本机世界删掉。 */
    private static boolean pollHandover(ClientLevel level, NativePeer peer, Owned owned)
            throws Throwable {
        owned.waitTicks++;
        int state = peer.handoverFrozen(owned.id);
        if (state == 0) {
            double x = owned.entity.getX();
            double y = owned.entity.getY();
            double z = owned.entity.getZ();
            level.removeEntity(owned.entity.getId(), Entity.RemovalReason.DISCARDED);
            RadionoiseMod.LOGGER.info(
                    "[radionoise] handed over entity {} at ({}, {}, {}): local copy removed after {} ticks",
                    owned.key, x, y, z, owned.waitTicks);
            return true;
        }
        if (state < 0 || owned.waitTicks >= HANDOVER_TIMEOUT_TICKS) {
            int cancelled = peer.handoverCancel(owned.id);
            unfreeze(owned);
            owned.handingOff = false;
            owned.waitTicks = 0;
            RadionoiseMod.LOGGER.warn(
                    "[radionoise] handover of entity {} cancelled (frozen={}, cancel={})",
                    owned.key, state, cancelled);
        }
        return false;
    }

    private static NativePeer.C1Peer peerFor(NativePeer peer, int regionX, int regionZ)
            throws Throwable {
        for (NativePeer.C1Peer entry : peer.c1Peers()) {
            for (NativePeer.Region region : entry.regions()) {
                if (region.x() == regionX && region.z() == regionZ) {
                    return entry;
                }
            }
        }
        return null;
    }

    private static void freeze(Owned owned) {
        if (!owned.frozen) {
            owned.frozen = true;
            FROZEN.add(owned.entity.getId());
        }
    }

    private static void unfreeze(Owned owned) {
        owned.frozen = false;
        FROZEN.remove(owned.entity.getId());
    }

    /** 客户端就地生成的实体没有服务端 id，用负数段避开服务端分配的 id。 */
    static int nextLocalEntityId() {
        return LOCAL_ID.decrementAndGet();
    }

    private static byte[] entityId(Entity entity) {
        UUID uuid = entity.getUUID();
        return ByteBuffer.allocate(16)
                .putLong(uuid.getMostSignificantBits())
                .putLong(uuid.getLeastSignificantBits())
                .array();
    }

    private static UUID uuidOf(byte[] id) {
        ByteBuffer in = ByteBuffer.wrap(id);
        return new UUID(in.getLong(), in.getLong());
    }
}
