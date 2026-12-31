package dev.radionoise;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

final class PayloadCompressionTest {
    @Test
    void roundTripKeepsHistoryAcrossBatches() {
        try (PayloadCompression codec = new PayloadCompression()) {
            byte[] first = new byte[4096];
            java.util.Arrays.fill(first, (byte) 'a');
            byte[] second = "short batch".getBytes();
            byte[] third = new byte[8192];
            for (int i = 0; i < third.length; i++) {
                third[i] = (byte) (i % 251);
            }
            List<byte[]> batches = List.of(first, second, third);
            List<byte[]> envelopes = new ArrayList<>();
            for (byte[] batch : batches) {
                envelopes.add(codec.compress(batch));
            }
            for (int i = 0; i < batches.size(); i++) {
                assertArrayEquals(batches.get(i), codec.decompress(envelopes.get(i)));
            }
        }
    }

    @Test
    void repeatedBatchBecomesSmall() {
        try (PayloadCompression codec = new PayloadCompression()) {
            byte[] base = new byte[400];
            for (int i = 0; i < base.length; i++) {
                base[i] = (byte) ('a' + i % 26);
            }
            byte[] first = codec.compress(base);
            assertArrayEquals(base, codec.decompress(first));
            byte[] second = codec.compress(base);
            assertArrayEquals(base, codec.decompress(second));
            assertTrue(second.length < 40, "重复批次仍然很大：" + second.length);
        }
    }

    @Test
    void rejectsBadEnvelopeAndTruncation() {
        try (PayloadCompression codec = new PayloadCompression()) {
            byte[] envelope = codec.compress("hello".getBytes());
            assertThrows(IllegalArgumentException.class,
                    () -> codec.decompress(new byte[] {2, 0, 0, 0, 0}));
            byte[] wrongLength = envelope.clone();
            wrongLength[1] = 77;
            assertThrows(IllegalArgumentException.class, () -> codec.decompress(wrongLength));
            byte[] emptyBody = java.util.Arrays.copyOf(envelope, PayloadCompression.ENVELOPE_HEADER_LEN);
            assertThrows(IllegalArgumentException.class, () -> codec.decompress(emptyBody));
        }
    }
}
