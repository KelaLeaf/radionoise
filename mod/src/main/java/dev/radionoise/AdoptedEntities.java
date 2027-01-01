package dev.radionoise;

import java.util.ArrayList;
import java.util.List;

/** 边界实体交接的接管结果，字节格式是核心 `Vec<Adopted>` 的 postcard 编码。 */
final class AdoptedEntities {
    /** 实体标识、接管时状态、交接方最后 tick 与要补的 tick 数。 */
    record Adopted(byte[] entity, byte[] state, long lastTick, int catchUp) {}

    private AdoptedEntities() {}

    static List<Adopted> decode(byte[] bytes) {
        List<Adopted> adopted = new ArrayList<>();
        Cursor cursor = new Cursor(bytes);
        long count = cursor.varint();
        if (count > bytes.length) {
            throw new IllegalArgumentException("接管结果数量超过字节长度");
        }
        for (long i = 0; i < count; i++) {
            byte[] entity = cursor.bytes(16);
            byte[] state = cursor.bytes((int) cursor.varint());
            long lastTick = cursor.varint();
            int catchUp = cursor.u8();
            adopted.add(new Adopted(entity, state, lastTick, catchUp));
        }
        if (!cursor.atEnd()) {
            throw new IllegalArgumentException("接管结果后面还有多余字节");
        }
        return adopted;
    }

    private static final class Cursor {
        private final byte[] bytes;
        private int offset;

        Cursor(byte[] bytes) {
            this.bytes = bytes;
        }

        boolean atEnd() {
            return offset == bytes.length;
        }

        int u8() {
            if (offset >= bytes.length) {
                throw new IllegalArgumentException("接管结果被截断");
            }
            return bytes[offset++] & 0xff;
        }

        byte[] bytes(int length) {
            if (length < 0 || length > bytes.length - offset) {
                throw new IllegalArgumentException("接管结果被截断");
            }
            byte[] out = new byte[length];
            System.arraycopy(bytes, offset, out, 0, length);
            offset += length;
            return out;
        }

        long varint() {
            long value = 0;
            for (int shift = 0; shift < 64; shift += 7) {
                int next = u8();
                value |= (long) (next & 0x7f) << shift;
                if ((next & 0x80) == 0) {
                    return value;
                }
            }
            throw new IllegalArgumentException("接管结果里的变长整数过长");
        }
    }
}
