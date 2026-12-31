package dev.radionoise;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

final class FrameBatchTest {
    private static byte[] frame(int seed, int bodyLength) {
        byte[] frame = new byte[4 + 8 + bodyLength];
        int body = 8 + bodyLength;
        frame[0] = (byte) body;
        frame[1] = (byte) (body >>> 8);
        frame[2] = (byte) (body >>> 16);
        frame[3] = (byte) (body >>> 24);
        for (int i = 4; i < frame.length; i++) {
            frame[i] = (byte) (seed + i);
        }
        return frame;
    }

    @Test
    void smallFramesShareOnePayload() {
        List<byte[]> frames = List.of(frame(1, 10), frame(2, 20), frame(3, 30));
        List<byte[]> payloads = FrameBatch.pack(frames);
        assertEquals(1, payloads.size());
        List<byte[]> split = FrameBatch.split(payloads.get(0));
        assertEquals(3, split.size());
        for (int i = 0; i < frames.size(); i++) {
            assertArrayEquals(frames.get(i), split.get(i));
        }
    }

    @Test
    void payloadSplitsBeforeCrossingTheCap() {
        byte[] a = frame(1, 40 * 1024);
        byte[] b = frame(2, 40 * 1024);
        List<byte[]> payloads = FrameBatch.pack(List.of(a, b));
        assertEquals(2, payloads.size());
        assertArrayEquals(a, payloads.get(0));
        assertArrayEquals(b, payloads.get(1));
        List<byte[]> out = new ArrayList<>();
        for (byte[] payload : payloads) {
            out.addAll(FrameBatch.split(payload));
        }
        assertEquals(2, out.size());
        assertArrayEquals(a, out.get(0));
        assertArrayEquals(b, out.get(1));
    }

    @Test
    void oversizedFrameGetsItsOwnPayload() {
        byte[] small = frame(1, 10);
        byte[] big = frame(2, FrameBatch.MAX_PAYLOAD_BYTES);
        List<byte[]> payloads = FrameBatch.pack(List.of(small, big, small));
        assertEquals(3, payloads.size());
        assertArrayEquals(small, payloads.get(0));
        assertArrayEquals(big, payloads.get(1));
        assertArrayEquals(small, payloads.get(2));
    }

    @Test
    void emptyInputAndTruncatedPayload() {
        assertTrue(FrameBatch.pack(List.of()).isEmpty());
        assertTrue(FrameBatch.split(new byte[0]).isEmpty());
        byte[] frame = frame(1, 10);
        assertThrows(IllegalArgumentException.class,
                () -> FrameBatch.split(Arrays.copyOf(frame, frame.length - 1)));
        assertThrows(IllegalArgumentException.class,
                () -> FrameBatch.split(Arrays.copyOf(frame, frame.length + 1)));
        assertThrows(IllegalArgumentException.class, () -> FrameBatch.split(new byte[4]));
    }
}
