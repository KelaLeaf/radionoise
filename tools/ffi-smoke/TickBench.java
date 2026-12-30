import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.List;

/** 测一次加入方 tick 调用的往返耗时：Java -> FFM -> 原生宿主 -> wasm -> 返回。 */
public final class TickBench {
    private static final int WARMUP = 20_000;
    private static final int SAMPLES = 50_000;

    private static MethodHandle open, start, handle, tick, status, free, freeBytes;
    private static long count;

    public static void main(String[] args) throws Throwable {
        if (args.length != 2) {
            System.err.println("用法: TickBench <libradionoise_host_ffi.so> <radionoise_core.wasm>");
            System.exit(2);
        }
        Linker linker = Linker.nativeLinker();
        SymbolLookup lookup = SymbolLookup.libraryLookup(Path.of(args[0]), Arena.global());
        open = linker.downcallHandle(lookup.find("rn_session_new").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_LONG,
                        ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
        start = linker.downcallHandle(lookup.find("rn_session_start").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
        handle = linker.downcallHandle(lookup.find("rn_session_handle_frame").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                        ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
        tick = linker.downcallHandle(lookup.find("rn_session_tick").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
        status = linker.downcallHandle(lookup.find("rn_session_status").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_BYTE, ValueLayout.JAVA_LONG));
        free = linker.downcallHandle(lookup.find("rn_session_free").orElseThrow(),
                FunctionDescriptor.ofVoid(ValueLayout.JAVA_LONG));
        freeBytes = linker.downcallHandle(lookup.find("rn_bytes_free").orElseThrow(),
                FunctionDescriptor.ofVoid(ValueLayout.ADDRESS, ValueLayout.JAVA_INT));

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment wasm = arena.allocateFrom(args[1]);
            MemorySegment outLen = arena.allocate(ValueLayout.JAVA_INT);
            long authority = (long) open.invokeExact(wasm, 1, MemorySegment.NULL);
            long peer = (long) open.invokeExact(wasm, 0, MemorySegment.NULL);
            if (authority == 0 || peer == 0) {
                throw new IllegalStateException("会话创建失败");
            }
            runHandshake(peer, authority, arena, outLen);
            int peerState = (byte) status.invokeExact(peer) & 0xff;
            if (peerState != 5) {
                throw new IllegalStateException("加入方未到 Ready，状态 " + peerState);
            }

            for (int i = 0; i < WARMUP; i++) {
                tickOnce(peer, arena, outLen);
            }
            long[] samples = new long[SAMPLES];
            count = 0;
            long begin = System.nanoTime();
            for (int i = 0; i < SAMPLES; i++) {
                long started = System.nanoTime();
                tickOnce(peer, arena, outLen);
                samples[i] = System.nanoTime() - started;
            }
            long elapsed = System.nanoTime() - begin;
            Arrays.sort(samples);
            System.out.printf(
                    "ticks=%d frames=%d avg=%.2fus p50=%.2fus p95=%.2fus p99=%.2fus p99.9=%.2fus max=%.2fus (wall %.3fs)%n",
                    SAMPLES, count, elapsed / 1000.0 / SAMPLES,
                    percentile(samples, 50.0), percentile(samples, 95.0), percentile(samples, 99.0),
                    percentile(samples, 99.9), samples[SAMPLES - 1] / 1000.0, elapsed / 1e9);

            free.invokeExact(peer);
            free.invokeExact(authority);
        }
    }

    private static void tickOnce(long peer, Arena arena, MemorySegment outLen) throws Throwable {
        outLen.set(ValueLayout.JAVA_INT, 0, 0);
        MemorySegment buffer = (MemorySegment) tick.invokeExact(peer, outLen);
        count += unpack(buffer, outLen).size();
    }

    private static void runHandshake(long peer, long authority, Arena arena, MemorySegment outLen)
            throws Throwable {
        ArrayDeque<byte[]> toAuthority = new ArrayDeque<>(startSession(peer, arena, outLen));
        ArrayDeque<byte[]> toPeer = new ArrayDeque<>();
        for (int round = 0; round < 1024 && (!toAuthority.isEmpty() || !toPeer.isEmpty()); round++) {
            while (!toAuthority.isEmpty()) {
                toPeer.addAll(handleFrame(authority, toAuthority.poll(), arena, outLen));
            }
            while (!toPeer.isEmpty()) {
                toAuthority.addAll(handleFrame(peer, toPeer.poll(), arena, outLen));
            }
        }
    }

    private static List<byte[]> startSession(long session, Arena arena, MemorySegment outLen)
            throws Throwable {
        outLen.set(ValueLayout.JAVA_INT, 0, 0);
        MemorySegment buffer = (MemorySegment) start.invokeExact(session, outLen);
        return unpack(buffer, outLen);
    }

    private static List<byte[]> handleFrame(long session, byte[] frame, Arena arena, MemorySegment outLen)
            throws Throwable {
        MemorySegment input = arena.allocateFrom(ValueLayout.JAVA_BYTE, frame);
        outLen.set(ValueLayout.JAVA_INT, 0, 0);
        MemorySegment buffer = (MemorySegment) handle.invokeExact(session, input, frame.length, outLen);
        return unpack(buffer, outLen);
    }

    private static List<byte[]> unpack(MemorySegment buffer, MemorySegment outLen) throws Throwable {
        int length = outLen.get(ValueLayout.JAVA_INT, 0);
        if (buffer.equals(MemorySegment.NULL)) {
            throw new IllegalStateException("native 调用失败");
        }
        byte[] all = buffer.reinterpret(length).toArray(ValueLayout.JAVA_BYTE);
        freeBytes.invokeExact(buffer, length);
        ByteBuffer in = ByteBuffer.wrap(all).order(ByteOrder.LITTLE_ENDIAN);
        int count = in.getInt();
        List<byte[]> frames = new java.util.ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            byte[] frame = new byte[in.getInt()];
            in.get(frame);
            frames.add(frame);
        }
        return frames;
    }

    private static double percentile(long[] sorted, double p) {
        int index = (int) Math.ceil(p / 100.0 * sorted.length) - 1;
        return sorted[Math.max(0, Math.min(index, sorted.length - 1))] / 1000.0;
    }
}
