package dev.radionoise;

/** 状态哈希 v0.1 的 Zobrist 运算，算法见公开文档的状态哈希规格。 */
final class Zobrist {
    static final long[] LANE_SEEDS = {
        0x243F6A8885A308D3L, 0x13198A2E03707344L,
        0xA4093822299F31D0L, 0x082EFA98EC4E6C89L
    };
    static final long STATE_MUL = 0x9E3779B97F4A7C15L;
    static final long X_MUL = 0xD6E8FEB86659FD93L;
    static final long Y_MUL = 0xA5A3564E27F8862FL;
    static final long Z_MUL = 0x8F1BBCDCBFA5A3C1L;

    private Zobrist() {}

    static long[] blockHash(int stateId, int x, int y, int z) {
        long state = Integer.toUnsignedLong(stateId) * STATE_MUL;
        long px = Integer.toUnsignedLong(x) * X_MUL;
        long py = Integer.toUnsignedLong(y) * Y_MUL;
        long pz = Integer.toUnsignedLong(z) * Z_MUL;
        long[] out = new long[4];
        for (int lane = 0; lane < 4; lane++) {
            out[lane] = mix64(LANE_SEEDS[lane] ^ state ^ px ^ py ^ pz);
        }
        return out;
    }

    static void xorBlock(long[] digest, int stateId, int x, int y, int z) {
        long[] hash = blockHash(stateId, x, y, z);
        for (int lane = 0; lane < 4; lane++) {
            digest[lane] ^= hash[lane];
        }
    }

    static long mix64(long z) {
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }

    static byte[] toBytes(long[] lanes) {
        byte[] out = new byte[32];
        for (int lane = 0; lane < 4; lane++) {
            long value = lanes[lane];
            for (int byteIndex = 0; byteIndex < 8; byteIndex++) {
                out[lane * 8 + byteIndex] = (byte) (value >>> (byteIndex * 8));
            }
        }
        return out;
    }
}
