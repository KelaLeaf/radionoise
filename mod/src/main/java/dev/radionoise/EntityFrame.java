package dev.radionoise;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.Arrays;

/** 边界实体交接状态字节的框架：8 字节前缀、实体类型标识符与 NBT 原始字节。 */
final class EntityFrame {
    private static final byte[] MAGIC = {'R', 'N', 'E', 'N', 'T', '0', '0', '1'};

    record Frame(String type, byte[] nbt) {}

    private EntityFrame() {}

    static byte[] wrap(String type, byte[] nbt) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            out.write(MAGIC);
            out.writeUTF(type);
            out.write(nbt);
        }
        return bytes.toByteArray();
    }

    /** 只拆前缀和字段，NBT 留在原始字节里，等真正要建实体时再解。 */
    static Frame decode(byte[] data) throws IOException {
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(data))) {
            byte[] magic = new byte[MAGIC.length];
            in.readFully(magic);
            if (!Arrays.equals(magic, MAGIC)) {
                throw new IllegalArgumentException("实体状态前缀不对");
            }
            String type = in.readUTF();
            byte[] nbt = in.readAllBytes();
            if (nbt.length == 0) {
                throw new IllegalArgumentException("实体状态里没有 NBT");
            }
            return new Frame(type, nbt);
        }
    }
}
