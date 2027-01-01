package dev.radionoise;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.HexFormat;

import org.junit.jupiter.api.Test;

/** 状态哈希 v0.1 的测试向量，与公开文档和内核实现一致。 */
class ZobristTest {
    private static String hex(long[] lanes) {
        return HexFormat.of().formatHex(Zobrist.toBytes(lanes));
    }

    private static long[] digest(int... blocks) {
        long[] digest = new long[4];
        for (int i = 0; i < blocks.length; i += 4) {
            Zobrist.xorBlock(digest, blocks[i], blocks[i + 1], blocks[i + 2], blocks[i + 3]);
        }
        return digest;
    }

    @Test
    void matchesTheDocumentedVectors() {
        assertEquals(
                "0000000000000000000000000000000000000000000000000000000000000000",
                hex(digest()));
        assertEquals(
                "06d475026e4fa49d0aa213d97b4d64e729acbbe9d9df1a592605e87a2bfb29e9",
                hex(digest(1, 0, 0, 0)));
        assertEquals(
                "23d289f6b7f41cf9852ff7d4ec42a0b984f1b7057d878fd345f0cd8f9dcdd2d0",
                hex(digest(1, 0, 0, 0, 2, 1, 0, 0)));
        assertEquals(
                "9ef463a14811b4e587ec8e4ccf8940d8308ad54d26d1a74cae1d371a273492d1",
                hex(digest(1, 0, 0, 0, 2, 1, 0, 0, 3, -1, 64, -2)));
    }
}
