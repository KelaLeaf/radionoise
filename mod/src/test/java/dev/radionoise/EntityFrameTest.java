package dev.radionoise;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.Arrays;

import org.junit.jupiter.api.Test;

class EntityFrameTest {
    private static byte[] frame(String type, byte[] nbt) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            out.write(new byte[] {'R', 'N', 'E', 'N', 'T', '0', '0', '1'});
            out.writeUTF(type);
            out.write(nbt);
        }
        return bytes.toByteArray();
    }

    @Test
    void decodesTypeAndNbtBytes() throws IOException {
        byte[] nbt = {10, 0, 0, 0};
        EntityFrame.Frame decoded = EntityFrame.decode(EntityFrame.wrap("minecraft:item", nbt));
        assertEquals("minecraft:item", decoded.type());
        assertArrayEquals(nbt, decoded.nbt());
    }

    @Test
    void rejectsWrongMagicMissingNbtAndTruncatedInput() throws IOException {
        byte[] wrongMagic = frame("minecraft:item", new byte[] {1});
        wrongMagic[0] = 'X';
        assertThrows(IllegalArgumentException.class, () -> EntityFrame.decode(wrongMagic));
        assertThrows(
                IllegalArgumentException.class,
                () -> EntityFrame.decode(EntityFrame.wrap("minecraft:item", new byte[0])));
        byte[] truncated = frame("minecraft:item", new byte[] {1});
        assertThrows(
                IOException.class,
                () -> EntityFrame.decode(Arrays.copyOf(truncated, 9)));
    }
}
