package dev.radionoise;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import net.minecraft.client.multiplayer.ClientLevel;
import net.minecraft.world.level.ChunkPos;
import net.minecraft.world.level.chunk.LevelChunk;
import net.minecraft.world.level.chunk.status.ChunkStatus;

/**
 * 把当前区域的区块快照按 tick 分批交给本机权威。每个 tick 最多编码并发送一个区块，
 * 区域里的 64 个区块都收下后落一次初始检查点，之后补发变化的区块。
 */
public final class ChunkFeed {
    /** 区域切换、退出时清空进度。 */
    private static int regionX;
    private static int regionZ;
    private static boolean regionSet;
    private static final boolean[] fed = new boolean[64];
    private static boolean initialDone;
    private static final Set<Long> dirty = new LinkedHashSet<>();
    private static int pendingChunkX;
    private static int pendingChunkZ;
    private static byte[] pendingState;
    private static byte[] pendingBlob;
    private static boolean pendingInitial;
    private static boolean pendingValid;
    private static int commitAttempts;
    private static boolean ownerSeen;
    private static long ownerEpoch;

    private ChunkFeed() {}

    static void clear() {
        regionSet = false;
        initialDone = false;
        pendingValid = false;
        commitAttempts = 0;
        ownerSeen = false;
        ownerEpoch = 0;
        for (int i = 0; i < fed.length; i++) {
            fed[i] = false;
        }
        dirty.clear();
    }

    /** 区块内容变化或整包替换时调用；还在初始同步时只记下已经喂过的区块。 */
    public static void markDirty(ChunkPos pos) {
        if (!regionSet) {
            return;
        }
        int chunkX = pos.x();
        int chunkZ = pos.z();
        if (Math.floorDiv(chunkX, 8) != regionX || Math.floorDiv(chunkZ, 8) != regionZ) {
            return;
        }
        if (pendingValid && pendingChunkX == chunkX && pendingChunkZ == chunkZ) {
            pendingValid = false;
        }
        if (initialDone || fed[slotOf(chunkX, chunkZ)]) {
            dirty.add(keyOf(chunkX, chunkZ));
        }
    }

    /**
     * 推进一步：重发上次没被收下的区块，或编码下一个区块，或在整区喂完后落初始检查点。
     * 返回本 tick 要发出去的帧。
     */
    static List<byte[]> tick(ClientLevel level, NativePeer peer, int playerRegionX, int playerRegionZ)
            throws Throwable {
        if (!regionSet || regionX != playerRegionX || regionZ != playerRegionZ) {
            reset(playerRegionX, playerRegionZ);
            ownerSeen = false;
        }
        // 本机权威的接管状态变了（区域被重授新 epoch 或撤回）就重喂整区。
        Long epoch = peer.localEpoch(regionX, regionZ);
        if (ownerSeen && (epoch == null || epoch != ownerEpoch)) {
            reset(regionX, regionZ);
        }
        ownerSeen = epoch != null;
        if (epoch != null) {
            ownerEpoch = epoch;
        }
        if (pendingValid) {
            return resendPending(peer);
        }
        if (!initialDone) {
            for (int slot = 0; slot < 64; slot++) {
                if (fed[slot]) {
                    continue;
                }
                int chunkX = regionX * 8 + slot / 8;
                int chunkZ = regionZ * 8 + slot % 8;
                LevelChunk chunk = loaded(level, chunkX, chunkZ);
                if (chunk != null) {
                    return sendChunk(level, peer, chunk, true);
                }
            }
            for (int slot = 0; slot < 64; slot++) {
                if (!fed[slot]) {
                    // 还有区块没加载，等客户端把它们载进来。
                    return List.of();
                }
            }
            return commit(peer);
        }
        for (long key : dirty) {
            LevelChunk chunk = loaded(level, (int) (key >> 32), (int) key);
            if (chunk != null) {
                return sendChunk(level, peer, chunk, false);
            }
        }
        return List.of();
    }

    private static void reset(int newRegionX, int newRegionZ) {
        regionX = newRegionX;
        regionZ = newRegionZ;
        regionSet = true;
        initialDone = false;
        pendingValid = false;
        commitAttempts = 0;
        for (int i = 0; i < fed.length; i++) {
            fed[i] = false;
        }
        dirty.clear();
    }

    private static List<byte[]> resendPending(NativePeer peer) throws Throwable {
        NativePeer.LocalResult result = peer.localChunk(
                regionX, regionZ, pendingChunkX, pendingChunkZ, pendingState, pendingBlob);
        if (result.accepted()) {
            accepted(pendingChunkX, pendingChunkZ, pendingInitial);
            pendingValid = false;
        }
        return result.frames();
    }

    private static List<byte[]> sendChunk(ClientLevel level, NativePeer peer, LevelChunk chunk, boolean initial)
            throws Throwable {
        int chunkX = chunk.getPos().x();
        int chunkZ = chunk.getPos().z();
        byte[] state = ClientDigest.chunkDigest(level, chunk);
        byte[] blob = ClientChunkSnapshots.encode(level, chunk);
        NativePeer.LocalResult result =
                peer.localChunk(regionX, regionZ, chunkX, chunkZ, state, blob);
        if (result.accepted()) {
            accepted(chunkX, chunkZ, initial);
        } else {
            pendingChunkX = chunkX;
            pendingChunkZ = chunkZ;
            pendingState = state;
            pendingBlob = blob;
            pendingInitial = initial;
            pendingValid = true;
        }
        return result.frames();
    }

    private static void accepted(int chunkX, int chunkZ, boolean initial) {
        if (initial) {
            fed[slotOf(chunkX, chunkZ)] = true;
        } else {
            dirty.remove(keyOf(chunkX, chunkZ));
        }
    }

    private static List<byte[]> commit(NativePeer peer) throws Throwable {
        NativePeer.LocalResult result = peer.localCommit(regionX, regionZ);
        if (result.accepted()) {
            initialDone = true;
            commitAttempts = 0;
            RadionoiseMod.LOGGER.info(
                    "[radionoise] local authority took region ({}, {})", regionX, regionZ);
        } else {
            commitAttempts++;
            if (commitAttempts == 200) {
                RadionoiseMod.LOGGER.warn(
                        "[radionoise] local authority has not accepted region ({}, {}) yet",
                        regionX,
                        regionZ);
            }
        }
        return result.frames();
    }

    private static LevelChunk loaded(ClientLevel level, int chunkX, int chunkZ) {
        return level.getChunkSource().getChunk(chunkX, chunkZ, ChunkStatus.FULL, false);
    }

    private static int slotOf(int chunkX, int chunkZ) {
        return Math.floorMod(chunkX, 8) * 8 + Math.floorMod(chunkZ, 8);
    }

    private static long keyOf(int chunkX, int chunkZ) {
        return ((long) chunkX << 32) | (chunkZ & 0xffffffffL);
    }
}
