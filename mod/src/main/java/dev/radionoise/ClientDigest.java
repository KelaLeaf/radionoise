package dev.radionoise;

import java.lang.ref.WeakReference;
import java.util.HashMap;
import java.util.Map;

import net.minecraft.client.multiplayer.ClientLevel;
import net.minecraft.core.BlockPos;
import net.minecraft.world.level.ChunkPos;
import net.minecraft.world.level.block.Block;
import net.minecraft.world.level.block.state.BlockState;
import net.minecraft.world.level.chunk.LevelChunk;
import net.minecraft.world.level.chunk.LevelChunkSection;
import net.minecraft.world.level.chunk.status.ChunkStatus;

/**
 * 客户端世界状态的 Zobrist 摘要，算法见公开文档的状态哈希规格。
 * 区块摘要按需全量扫描，之后用方块变化做增量更新。
 */
public final class ClientDigest {
    /** 每 tick 最多全量扫描多少个区块，区域首次补齐时把扫描时间摊开。 */
    private static final int SCAN_BUDGET = 2;
    private static final int CACHE_LIMIT = 256;

    private static final class Entry {
        final WeakReference<LevelChunk> chunk;
        final long[] digest;

        Entry(LevelChunk chunk, long[] digest) {
            this.chunk = new WeakReference<>(chunk);
            this.digest = digest;
        }
    }

    private static final Map<ChunkPos, Entry> CACHE = new HashMap<>();
    /** 自会话开始每个区域观察到的方块状态变化次数，键是区域坐标。 */
    private static final Map<Long, long[]> BLOCK_CHANGES = new HashMap<>();

    private ClientDigest() {}

    static void clear() {
        CACHE.clear();
        BLOCK_CHANGES.clear();
    }

    private static long regionKey(int regionX, int regionZ) {
        return ((long) regionX << 32) ^ (regionZ & 0xffffffffL);
    }

    /** 记一次方块状态变化；新旧状态 id 相同的不算。 */
    static void countBlockChange(int chunkX, int chunkZ, int oldId, int newId) {
        if (oldId == newId) {
            return;
        }
        int regionX = Math.floorDiv(chunkX, 8);
        int regionZ = Math.floorDiv(chunkZ, 8);
        BLOCK_CHANGES.computeIfAbsent(regionKey(regionX, regionZ), key -> new long[1])[0]++;
    }

    /** 自会话开始，这个区域观察到的方块状态变化次数；核心用它算每次摘要的区间计数。 */
    static long blocksChanged(int regionX, int regionZ) {
        long[] count = BLOCK_CHANGES.get(regionKey(regionX, regionZ));
        return count == null ? 0 : count[0];
    }

    /** 区块内容被整包替换后，这个区块的缓存摘要作废，下次按需重算。 */
    public static void invalidate(LevelChunk chunk) {
        CACHE.remove(chunk.getPos());
    }

    /** 记录一个方块变化；已经算过摘要的区块做增量更新，没算过的区块留给首次扫描。 */
    public static void noteChange(LevelChunk chunk, BlockPos pos, BlockState oldState, BlockState newState) {
        int oldId = Block.getId(oldState);
        int newId = Block.getId(newState);
        if (oldId == newId) {
            return;
        }
        countBlockChange(chunk.getPos().x(), chunk.getPos().z(), oldId, newId);
        Entry entry = CACHE.get(chunk.getPos());
        if (entry == null) {
            return;
        }
        if (entry.chunk.get() != chunk) {
            CACHE.remove(chunk.getPos());
            return;
        }
        Zobrist.xorBlock(entry.digest, oldId, pos.getX(), pos.getY(), pos.getZ());
        Zobrist.xorBlock(entry.digest, newId, pos.getX(), pos.getY(), pos.getZ());
    }

    /** 区域内已加载区块摘要的异或；区域还没全部加载或摘要还没补齐时返回 null。 */
    static byte[] regionDigest(ClientLevel level, int regionX, int regionZ, int chunksPerSide) {
        int firstChunkX = regionX * chunksPerSide;
        int firstChunkZ = regionZ * chunksPerSide;
        int scanned = 0;
        boolean complete = true;
        long[] region = new long[4];
        for (int dx = 0; dx < chunksPerSide; dx++) {
            for (int dz = 0; dz < chunksPerSide; dz++) {
                int chunkX = firstChunkX + dx;
                int chunkZ = firstChunkZ + dz;
                LevelChunk chunk =
                        level.getChunkSource().getChunk(chunkX, chunkZ, ChunkStatus.FULL, false);
                if (chunk == null) {
                    complete = false;
                    continue;
                }
                ChunkPos key = new ChunkPos(chunkX, chunkZ);
                Entry entry = CACHE.get(key);
                if (entry == null || entry.chunk.get() != chunk) {
                    if (scanned >= SCAN_BUDGET) {
                        complete = false;
                        continue;
                    }
                    entry = new Entry(chunk, computeChunkDigest(level, chunk));
                    CACHE.put(key, entry);
                    scanned++;
                }
                for (int lane = 0; lane < 4; lane++) {
                    region[lane] ^= entry.digest[lane];
                }
            }
        }
        trim(firstChunkX, firstChunkZ, chunksPerSide);
        return complete ? Zobrist.toBytes(region) : null;
    }

    private static void trim(int firstChunkX, int firstChunkZ, int chunksPerSide) {
        if (CACHE.size() <= CACHE_LIMIT) {
            return;
        }
        CACHE.keySet().removeIf(key -> key.x() < firstChunkX || key.x() >= firstChunkX + chunksPerSide
                || key.z() < firstChunkZ || key.z() >= firstChunkZ + chunksPerSide);
    }

    /** 区块的 Zobrist 摘要；没有缓存或缓存对应别的区块对象时当场扫描一遍。 */
    public static byte[] chunkDigest(ClientLevel level, LevelChunk chunk) {
        Entry entry = CACHE.get(chunk.getPos());
        if (entry == null || entry.chunk.get() != chunk) {
            entry = new Entry(chunk, computeChunkDigest(level, chunk));
            CACHE.put(chunk.getPos(), entry);
        }
        return Zobrist.toBytes(entry.digest);
    }

    private static long[] computeChunkDigest(ClientLevel level, LevelChunk chunk) {
        long[] digest = new long[4];
        LevelChunkSection[] sections = chunk.getSections();
        int minY = level.getMinY();
        int baseX = chunk.getPos().getMinBlockX();
        int baseZ = chunk.getPos().getMinBlockZ();
        for (int index = 0; index < sections.length; index++) {
            LevelChunkSection section = sections[index];
            if (section == null) {
                continue;
            }
            int baseY = minY + index * 16;
            for (int y = 0; y < 16; y++) {
                for (int z = 0; z < 16; z++) {
                    for (int x = 0; x < 16; x++) {
                        int stateId = Block.getId(section.getBlockState(x, y, z));
                        Zobrist.xorBlock(digest, stateId, baseX + x, baseY + y, baseZ + z);
                    }
                }
            }
        }
        return digest;
    }
}
