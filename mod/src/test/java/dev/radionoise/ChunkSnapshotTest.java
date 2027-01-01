package dev.radionoise;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Random;

import org.junit.jupiter.api.Test;

class ChunkSnapshotTest {
    private static final class ArraySource implements ChunkSnapshot.Source {
        final int chunkX;
        final int chunkZ;
        final int minY;
        final int[][] states;

        ArraySource(int chunkX, int chunkZ, int minY, int sections, long seed) {
            this.chunkX = chunkX;
            this.chunkZ = chunkZ;
            this.minY = minY;
            Random random = new Random(seed);
            this.states = new int[sections][4096];
            for (int section = 0; section < sections; section++) {
                int palette = 1 + random.nextInt(40);
                int[] local = new int[palette];
                for (int i = 0; i < palette; i++) {
                    local[i] = random.nextInt(0x10000);
                }
                for (int i = 0; i < 4096; i++) {
                    states[section][i] = local[random.nextInt(palette)];
                }
            }
        }

        @Override
        public int chunkX() {
            return chunkX;
        }

        @Override
        public int chunkZ() {
            return chunkZ;
        }

        @Override
        public int minY() {
            return minY;
        }

        @Override
        public int sectionCount() {
            return states.length;
        }

        @Override
        public int stateId(int section, int x, int y, int z) {
            return states[section][(y * 16 + z) * 16 + x];
        }
    }

    @Test
    void roundtripsMixedSections() {
        ArraySource source = new ArraySource(-3, 5, -64, 24, 7);
        byte[] encoded = ChunkSnapshot.encode(source);
        ChunkSnapshot.Decoded decoded = ChunkSnapshot.decode(encoded);
        assertEquals(-3, decoded.chunkX());
        assertEquals(5, decoded.chunkZ());
        assertEquals(-64, decoded.minY());
        assertEquals(24, decoded.sections().length);
        for (int section = 0; section < 24; section++) {
            assertArrayEquals(source.states[section], decoded.sections()[section]);
        }
    }

    @Test
    void uniformSectionUsesNoIndexBits() {
        ChunkSnapshot.Source source = new ChunkSnapshot.Source() {
            @Override
            public int chunkX() {
                return 0;
            }

            @Override
            public int chunkZ() {
                return 0;
            }

            @Override
            public int minY() {
                return -64;
            }

            @Override
            public int sectionCount() {
                return 1;
            }

            @Override
            public int stateId(int section, int x, int y, int z) {
                return 0;
            }
        };
        byte[] encoded = ChunkSnapshot.encode(source);
        // 魔数 8 + 坐标与 minY 12 + sectionCount 2 + paletteSize 2 + palette 4 + bits 1
        assertEquals(29, encoded.length);
        assertEquals(0, encoded[28]);
        ChunkSnapshot.Decoded decoded = ChunkSnapshot.decode(encoded);
        for (int value : decoded.sections()[0]) {
            assertEquals(0, value);
        }
    }

    @Test
    void encodeIsDeterministicForTheSameContent() {
        ArraySource first = new ArraySource(1, 2, -64, 24, 11);
        ArraySource second = new ArraySource(1, 2, -64, 24, 11);
        byte[] a = ChunkSnapshot.encode(first);
        byte[] b = ChunkSnapshot.encode(second);
        assertArrayEquals(a, b);
    }

    @Test
    void decodeRejectsBrokenInput() {
        byte[] encoded = ChunkSnapshot.encode(new ArraySource(0, 0, -64, 2, 3));
        byte[] badMagic = encoded.clone();
        badMagic[0] = 'X';
        assertThrows(IllegalArgumentException.class, () -> ChunkSnapshot.decode(badMagic));
        assertThrows(
                IllegalArgumentException.class,
                () -> ChunkSnapshot.decode(java.util.Arrays.copyOf(encoded, encoded.length - 1)));
        assertThrows(
                IllegalArgumentException.class,
                () -> ChunkSnapshot.decode(java.util.Arrays.copyOf(encoded, encoded.length + 1)));
    }
}
