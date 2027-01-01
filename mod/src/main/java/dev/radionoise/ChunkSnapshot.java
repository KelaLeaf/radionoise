package dev.radionoise;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 区块快照的字节格式。一个区块的全部方块状态按 section 打包：每个 section 先列调色板，
 * 再按方块顺序写调色板索引（位打包，低位在前）。相同内容得到相同字节。
 *
 * <pre>
 * "RNSNAP01"           8 字节魔数
 * chunkX, chunkZ       i32 小端
 * minY                 i32 小端
 * sectionCount         u16 小端
 * 每个 section：
 *   paletteSize        u16 小端
 *   palette[paletteSize] u32 小端，按方块顺序首次出现排列
 *   bits               u8；paletteSize 为 1 时写 0，否则为能装下调色板索引的最少位数
 *   packedIndices      ceil(4096 * bits / 8) 字节，按方块顺序，低位在前
 * </pre>
 *
 * 方块顺序是 y 从 0 到 15、z 再从 0 到 15、x 最后从 0 到 15；第 i 个方块的索引是
 * (y * 16 + z) * 16 + x。快照不含区块位置以外的上下文，区块坐标与 minY 写在头部。
 */
final class ChunkSnapshot {
    private static final byte[] MAGIC = {'R', 'N', 'S', 'N', 'A', 'P', '0', '1'};
    private static final int SECTION_BLOCKS = 16 * 16 * 16;

    /** 编码用的方块状态来源；section 内坐标为 0..15。 */
    interface Source {
        int chunkX();

        int chunkZ();

        int minY();

        int sectionCount();

        int stateId(int section, int x, int y, int z);
    }

    /** 解出的区块快照；sections[section][index] 是方块状态 id，index 与编码顺序一致。 */
    record Decoded(int chunkX, int chunkZ, int minY, int[][] sections) {}

    private ChunkSnapshot() {}

    static byte[] encode(Source source) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(MAGIC, 0, MAGIC.length);
        writeInt(out, source.chunkX());
        writeInt(out, source.chunkZ());
        writeInt(out, source.minY());
        int sectionCount = source.sectionCount();
        if (sectionCount > 0xFFFF) {
            throw new IllegalArgumentException("section 数量超出 u16：" + sectionCount);
        }
        writeShort(out, sectionCount);
        int[] indices = new int[SECTION_BLOCKS];
        for (int section = 0; section < sectionCount; section++) {
            Map<Integer, Integer> palette = new LinkedHashMap<>();
            for (int y = 0; y < 16; y++) {
                for (int z = 0; z < 16; z++) {
                    for (int x = 0; x < 16; x++) {
                        int state = source.stateId(section, x, y, z);
                        int index = (y * 16 + z) * 16 + x;
                        Integer slot = palette.get(state);
                        if (slot == null) {
                            slot = palette.size();
                            palette.put(state, slot);
                        }
                        indices[index] = slot;
                    }
                }
            }
            writeShort(out, palette.size());
            for (int state : palette.keySet()) {
                writeInt(out, state);
            }
            int bits = palette.size() <= 1
                    ? 0
                    : 32 - Integer.numberOfLeadingZeros(palette.size() - 1);
            out.write(bits);
            if (bits == 0) {
                continue;
            }
            byte[] packed = new byte[(SECTION_BLOCKS * bits + 7) / 8];
            for (int i = 0; i < SECTION_BLOCKS; i++) {
                int value = indices[i];
                for (int bit = 0; bit < bits; bit++) {
                    if (((value >>> bit) & 1) != 0) {
                        int position = i * bits + bit;
                        packed[position >>> 3] |= (byte) (1 << (position & 7));
                    }
                }
            }
            out.write(packed, 0, packed.length);
        }
        return out.toByteArray();
    }

    static Decoded decode(byte[] data) {
        ByteBuffer buffer = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        byte[] magic = new byte[MAGIC.length];
        if (data.length < MAGIC.length + 14) {
            throw new IllegalArgumentException("快照太短");
        }
        buffer.get(magic);
        if (!Arrays.equals(magic, MAGIC)) {
            throw new IllegalArgumentException("快照魔数不对");
        }
        int chunkX = buffer.getInt();
        int chunkZ = buffer.getInt();
        int minY = buffer.getInt();
        int sectionCount = Short.toUnsignedInt(buffer.getShort());
        int[][] sections = new int[sectionCount][];
        for (int section = 0; section < sectionCount; section++) {
            if (buffer.remaining() < 2) {
                throw new IllegalArgumentException("快照在 section 头处截断");
            }
            int paletteSize = Short.toUnsignedInt(buffer.getShort());
            if (paletteSize == 0 || paletteSize > SECTION_BLOCKS) {
                throw new IllegalArgumentException("调色板大小不对：" + paletteSize);
            }
            if (buffer.remaining() < paletteSize * 4L + 1) {
                throw new IllegalArgumentException("快照在调色板处截断");
            }
            int[] palette = new int[paletteSize];
            for (int i = 0; i < paletteSize; i++) {
                palette[i] = buffer.getInt();
            }
            int bits = Byte.toUnsignedInt(buffer.get());
            if (bits > 16 || (bits == 0 && paletteSize != 1)) {
                throw new IllegalArgumentException("位宽不对：" + bits);
            }
            int[] states = new int[SECTION_BLOCKS];
            if (bits == 0) {
                Arrays.fill(states, palette[0]);
            } else {
                int bytes = (SECTION_BLOCKS * bits + 7) / 8;
                if (buffer.remaining() < bytes) {
                    throw new IllegalArgumentException("快照在索引数据处截断");
                }
                byte[] packed = new byte[bytes];
                buffer.get(packed);
                for (int i = 0; i < SECTION_BLOCKS; i++) {
                    int value = 0;
                    for (int bit = 0; bit < bits; bit++) {
                        int position = i * bits + bit;
                        if (((packed[position >>> 3] >>> (position & 7)) & 1) != 0) {
                            value |= 1 << bit;
                        }
                    }
                    if (value >= paletteSize) {
                        throw new IllegalArgumentException("索引超出调色板：" + value);
                    }
                    states[i] = palette[value];
                }
            }
            sections[section] = states;
        }
        if (buffer.hasRemaining()) {
            throw new IllegalArgumentException("快照末尾有多余字节");
        }
        return new Decoded(chunkX, chunkZ, minY, sections);
    }

    private static void writeShort(ByteArrayOutputStream out, int value) {
        out.write(value & 0xFF);
        out.write((value >>> 8) & 0xFF);
    }

    private static void writeInt(ByteArrayOutputStream out, int value) {
        out.write(value & 0xFF);
        out.write((value >>> 8) & 0xFF);
        out.write((value >>> 16) & 0xFF);
        out.write((value >>> 24) & 0xFF);
    }
}
