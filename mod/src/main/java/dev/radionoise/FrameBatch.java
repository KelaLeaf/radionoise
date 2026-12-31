package dev.radionoise;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** C0 载荷与完整帧之间的拆分、合并。 */
final class FrameBatch {
    static final int MAX_PAYLOAD_BYTES = 64 * 1024;
    static final int MAX_FRAME_BYTES = 1024 * 1024;

    private FrameBatch() {}

    /** 把完整帧按顺序装进载荷；单帧超过上限时单独占一个载荷。 */
    static List<byte[]> pack(List<byte[]> frames) {
        List<byte[]> payloads = new ArrayList<>();
        ByteArrayOutputStream batch = new ByteArrayOutputStream();
        for (byte[] frame : frames) {
            if (frame.length > MAX_PAYLOAD_BYTES) {
                flush(batch, payloads);
                payloads.add(frame);
                continue;
            }
            if (batch.size() > 0 && batch.size() + frame.length > MAX_PAYLOAD_BYTES) {
                flush(batch, payloads);
            }
            batch.writeBytes(frame);
        }
        flush(batch, payloads);
        return payloads;
    }

    /** 拆开一个载荷里的完整帧；空载荷返回空列表。 */
    static List<byte[]> split(byte[] data) {
        List<byte[]> frames = new ArrayList<>();
        int offset = 0;
        while (offset < data.length) {
            if (data.length - offset < 4) {
                throw new IllegalArgumentException("载荷在一帧的长度中间结束");
            }
            long length = Integer.toUnsignedLong(
                    (data[offset] & 0xff)
                            | ((data[offset + 1] & 0xff) << 8)
                            | ((data[offset + 2] & 0xff) << 16)
                            | ((data[offset + 3] & 0xff) << 24));
            long total = 4 + length;
            if (length < 8 || total > MAX_FRAME_BYTES || total > data.length - offset) {
                throw new IllegalArgumentException("帧长度不对：" + length);
            }
            frames.add(Arrays.copyOfRange(data, offset, offset + (int) total));
            offset += (int) total;
        }
        return frames;
    }

    private static void flush(ByteArrayOutputStream batch, List<byte[]> payloads) {
        if (batch.size() == 0) {
            return;
        }
        payloads.add(batch.toByteArray());
        batch.reset();
    }
}
