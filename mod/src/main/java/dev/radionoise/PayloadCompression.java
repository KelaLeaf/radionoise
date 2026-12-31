package dev.radionoise;

import java.io.ByteArrayOutputStream;
import java.util.zip.DataFormatException;
import java.util.zip.Deflater;
import java.util.zip.Inflater;

/** 每方向的持久 deflate 流，信封格式与 Rust 侧的 `radionoise_wire::compress` 相同。 */
final class PayloadCompression implements AutoCloseable {
    static final int MAX_BATCH_BYTES = 1024 * 1024;
    static final int ENVELOPE_HEADER_LEN = 5;
    private static final int ENVELOPE_VERSION = 1;
    private static final int CHUNK = 16 * 1024;
    private static final int MAX_ROUNDS = 100_000;

    private final Deflater deflater = new Deflater(4, true);
    private final Inflater inflater = new Inflater(true);
    private final byte[] buffer = new byte[CHUNK];

    byte[] compress(byte[] input) {
        if (input.length > MAX_BATCH_BYTES) {
            throw new IllegalArgumentException("批次过大：" + input.length + " 字节");
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(input.length / 2 + 64);
        out.write(ENVELOPE_VERSION);
        out.write(input.length & 0xff);
        out.write((input.length >>> 8) & 0xff);
        out.write((input.length >>> 16) & 0xff);
        out.write((input.length >>> 24) & 0xff);
        deflater.setInput(input);
        int rounds = 0;
        while (true) {
            rounds++;
            if (rounds > MAX_ROUNDS) {
                throw new IllegalStateException("压缩没有结束");
            }
            int written = deflater.deflate(buffer, 0, buffer.length, Deflater.SYNC_FLUSH);
            if (written > 0) {
                out.write(buffer, 0, written);
            }
            if (written == 0) {
                break;
            }
        }
        return out.toByteArray();
    }

    byte[] decompress(byte[] envelope) {
        if (envelope.length < ENVELOPE_HEADER_LEN || (envelope[0] & 0xff) != ENVELOPE_VERSION) {
            throw new IllegalArgumentException("压缩批次信封不对");
        }
        long expectedLong = (envelope[1] & 0xffL)
                | ((envelope[2] & 0xffL) << 8)
                | ((envelope[3] & 0xffL) << 16)
                | ((envelope[4] & 0xffL) << 24);
        if (expectedLong > MAX_BATCH_BYTES) {
            throw new IllegalArgumentException("解压批次过大：" + expectedLong + " 字节");
        }
        int expected = (int) expectedLong;
        byte[] out = new byte[expected];
        byte[] scratch = new byte[CHUNK];
        int total = 0;
        inflater.setInput(envelope, ENVELOPE_HEADER_LEN, envelope.length - ENVELOPE_HEADER_LEN);
        int rounds = 0;
        try {
            while (true) {
                rounds++;
                if (rounds > MAX_ROUNDS) {
                    throw new IllegalStateException("解压没有结束");
                }
                int produced;
                if (total < expected) {
                    produced = inflater.inflate(out, total, expected - total);
                    total += produced;
                } else {
                    produced = inflater.inflate(scratch, 0, scratch.length);
                    if (produced > 0) {
                        throw new IllegalArgumentException("解压长度不符");
                    }
                }
                if (produced == 0) {
                    if (inflater.needsInput() || inflater.finished()) {
                        break;
                    }
                    throw new IllegalArgumentException("解压没有进展");
                }
            }
        } catch (DataFormatException error) {
            throw new IllegalArgumentException("压缩流损坏", error);
        }
        if (total != expected || inflater.getRemaining() != 0) {
            throw new IllegalArgumentException("解压长度不符");
        }
        return out;
    }

    @Override
    public void close() {
        deflater.end();
        inflater.end();
    }
}
