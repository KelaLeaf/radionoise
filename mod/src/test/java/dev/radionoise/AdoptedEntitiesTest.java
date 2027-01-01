package dev.radionoise;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

class AdoptedEntitiesTest {
    private static void varint(ByteArrayOutputStream out, long value) {
        while ((value & ~0x7fL) != 0) {
            out.write((int) ((value & 0x7f) | 0x80));
            value >>>= 7;
        }
        out.write((int) value);
    }

    /** 参数依次是实体标识、状态、交接方最后 tick 与补 tick 数。 */
    private static byte[] encode(byte[] entity, byte[] state, long lastTick, int catchUp) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        varint(out, 1);
        out.writeBytes(entity);
        varint(out, state.length);
        out.writeBytes(state);
        varint(out, lastTick);
        out.write(catchUp);
        return out.toByteArray();
    }

    @Test
    void decodesAdoptedEntities() {
        byte[] entity = new byte[16];
        for (int i = 0; i < entity.length; i++) {
            entity[i] = (byte) (0x40 + i);
        }
        byte[] state = new byte[1000];
        for (int i = 0; i < state.length; i++) {
            state[i] = (byte) (i * 7);
        }
        byte[] encoded = encode(entity, state, 1_000_000_000_000L, 2);
        List<AdoptedEntities.Adopted> adopted = AdoptedEntities.decode(encoded);
        assertEquals(1, adopted.size());
        AdoptedEntities.Adopted first = adopted.get(0);
        assertArrayEquals(entity, first.entity());
        assertArrayEquals(state, first.state());
        assertEquals(1_000_000_000_000L, first.lastTick());
        assertEquals(2, first.catchUp());
    }

    @Test
    void decodesEmptyStateAndEmptyList() {
        byte[] entity = new byte[16];
        Arrays.fill(entity, (byte) 0x5a);
        List<AdoptedEntities.Adopted> adopted =
                AdoptedEntities.decode(encode(entity, new byte[0], 0, 0));
        assertEquals(1, adopted.size());
        assertArrayEquals(entity, adopted.get(0).entity());
        assertEquals(0, adopted.get(0).state().length);
        assertEquals(0, adopted.get(0).lastTick());
        assertEquals(0, adopted.get(0).catchUp());
        assertEquals(new ArrayList<AdoptedEntities.Adopted>(), AdoptedEntities.decode(new byte[] {0}));
    }

    @Test
    void rejectsTruncatedAndTrailingBytes() {
        byte[] entity = new byte[16];
        byte[] encoded = encode(entity, new byte[] {1, 2, 3}, 40, 1);
        assertThrows(
                IllegalArgumentException.class,
                () -> AdoptedEntities.decode(Arrays.copyOf(encoded, encoded.length - 1)));
        byte[] trailing = Arrays.copyOf(encoded, encoded.length + 1);
        trailing[trailing.length - 1] = 0;
        assertThrows(IllegalArgumentException.class, () -> AdoptedEntities.decode(trailing));
    }
}
