package dev.radionoise;

import net.minecraft.client.multiplayer.ClientLevel;
import net.minecraft.world.level.block.Block;
import net.minecraft.world.level.chunk.LevelChunk;
import net.minecraft.world.level.chunk.LevelChunkSection;

/** 从客户端区块生成快照字节。 */
final class ClientChunkSnapshots {
    private ClientChunkSnapshots() {}

    static byte[] encode(ClientLevel level, LevelChunk chunk) {
        LevelChunkSection[] sections = chunk.getSections();
        return ChunkSnapshot.encode(new ChunkSnapshot.Source() {
            @Override
            public int chunkX() {
                return chunk.getPos().x();
            }

            @Override
            public int chunkZ() {
                return chunk.getPos().z();
            }

            @Override
            public int minY() {
                return level.getMinY();
            }

            @Override
            public int sectionCount() {
                return sections.length;
            }

            @Override
            public int stateId(int section, int x, int y, int z) {
                return Block.getId(sections[section].getBlockState(x, y, z));
            }
        });
    }
}
