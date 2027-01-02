import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

/** 用 FFM 的会话接口驱动加入方与权威演示跑完握手，验证 Java 侧能收发完整帧。 */
public final class SessionSmoke {
    private static final String[] NAMES = {
            "", "HELLO", "HELLO_ACK", "MANIFEST_REQ", "MANIFEST_RESP",
            "BLOB_REQ", "BLOB_CHUNK", "GRANT", "TICK_DIGEST", "REVOKE", "ASSET_REPORT",
            "CHECKPOINT_TIPS", "STATE_DELTA", "HANDOVER_PREPARE", "HANDOVER_READY",
            "HANDOVER_COMMIT", "CHUNK_INDEX_REQ", "CHUNK_INDEX", "CHUNK_REQ", "CHUNK_DATA"
    };
    private static final long[] count = new long[20];

    private static MethodHandle open, start, handle, tick, assets, report, status, free, freeBytes, lastError;
    private static MethodHandle localChunkFn, localCommitFn, localEpochFn;
    private static MethodHandle handoverBeginFn, handoverFrozenFn, handoverCancelFn, handlePeerFn,
            adoptedCountFn, takeAdoptedFn;
    private static MethodHandle c1ListenFn, c1ConnectFn, c1SendFn, c1StatusFn, c1EndpointsFn;
    private static MethodHandle c1PeersFn, c1ErrorFn, c1StopFn;

    public static void main(String[] args) throws Throwable {
        if (args.length != 2) {
            System.err.println("用法: SessionSmoke <libradionoise_host_ffi.so> <radionoise_core.wasm>");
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
        assets = linker.downcallHandle(lookup.find("rn_session_assets").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
        report = linker.downcallHandle(lookup.find("rn_session_report_assets").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                        ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
        status = linker.downcallHandle(lookup.find("rn_session_status").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_BYTE, ValueLayout.JAVA_LONG));
        free = linker.downcallHandle(lookup.find("rn_session_free").orElseThrow(),
                FunctionDescriptor.ofVoid(ValueLayout.JAVA_LONG));
        freeBytes = linker.downcallHandle(lookup.find("rn_bytes_free").orElseThrow(),
                FunctionDescriptor.ofVoid(ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
        lastError = linker.downcallHandle(lookup.find("rn_last_error").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS));
        localChunkFn = linker.downcallHandle(lookup.find("rn_session_local_chunk").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                        ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                        ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
                        ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
        localCommitFn = linker.downcallHandle(lookup.find("rn_session_local_commit").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                        ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS));
        localEpochFn = linker.downcallHandle(lookup.find("rn_session_local_epoch").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
                        ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
        handoverBeginFn = linker.downcallHandle(lookup.find("rn_session_handover_begin").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                        ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                        ValueLayout.ADDRESS));
        handoverFrozenFn = linker.downcallHandle(lookup.find("rn_session_handover_frozen").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
                        ValueLayout.ADDRESS));
        handoverCancelFn = linker.downcallHandle(lookup.find("rn_session_handover_cancel").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
                        ValueLayout.ADDRESS));
        handlePeerFn = linker.downcallHandle(lookup.find("rn_session_handle_peer_frame").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                        ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
        adoptedCountFn = linker.downcallHandle(lookup.find("rn_session_adopted_count").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG));
        takeAdoptedFn = linker.downcallHandle(lookup.find("rn_session_take_adopted").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                        ValueLayout.ADDRESS));
        c1ListenFn = linker.downcallHandle(lookup.find("rn_session_c1_listen").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                        ValueLayout.ADDRESS));
        c1ConnectFn = linker.downcallHandle(lookup.find("rn_session_c1_connect").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
                        ValueLayout.ADDRESS));
        c1SendFn = linker.downcallHandle(lookup.find("rn_session_c1_send").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
                        ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
        c1StatusFn = linker.downcallHandle(lookup.find("rn_session_c1_status").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG));
        c1EndpointsFn = linker.downcallHandle(lookup.find("rn_session_c1_endpoints").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                        ValueLayout.ADDRESS));
        c1PeersFn = linker.downcallHandle(lookup.find("rn_session_c1_peers").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                        ValueLayout.ADDRESS));
        c1ErrorFn = linker.downcallHandle(lookup.find("rn_session_c1_error").orElseThrow(),
                FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                        ValueLayout.ADDRESS));
        c1StopFn = linker.downcallHandle(lookup.find("rn_session_c1_stop").orElseThrow(),
                FunctionDescriptor.ofVoid(ValueLayout.JAVA_LONG));

        Path tempRoot = Files.createTempDirectory(Path.of("."), "rn-session-");
        Path cacheDir = Files.createDirectories(tempRoot.resolve("cache"));
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment wasm = arena.allocateFrom(args[1]);
            MemorySegment cachePath = arena.allocateFrom(cacheDir.toString());
            MemorySegment outLen = arena.allocate(ValueLayout.JAVA_INT);
            long authority = (long) open.invokeExact(wasm, 1, MemorySegment.NULL);
            if (authority == 0) {
                fail("创建权威会话失败: " + lastError());
            }

            long peer = (long) open.invokeExact(wasm, 0, cachePath);
            if (peer == 0) {
                fail("创建加入方会话失败: " + lastError());
            }
            runHandshake(peer, authority, arena, outLen);
            tick40(peer, authority, arena, outLen);
            require(peer, authority, 5, 1);
            if (count[1] != 1 || count[2] != 1 || count[3] != 1 || count[4] != 1
                    || count[5] != 0 || count[6] != 0
                    || count[16] != 2 || count[17] != 2 || count[18] != 2
                    || count[7] != 1 || count[8] != 0) {
                fail("第一轮计数不对");
            }
            long cached = countCacheFiles(cacheDir);
            if (cached != 2) {
                fail("缓存目录应有 2 个 blob，实际 " + cached);
            }
            System.out.println("round 1: CHUNK_INDEX_REQ=2 CHUNK_REQ=2 BLOB_REQ=0 cached=" + cached);
            free.invokeExact(peer);
            free.invokeExact(authority);
            authority = (long) open.invokeExact(wasm, 1, MemorySegment.NULL);

            Arrays.fill(count, 0);
            peer = (long) open.invokeExact(wasm, 0, cachePath);
            runHandshake(peer, authority, arena, outLen);
            require(peer, authority, 5, 1);
            if (count[5] != 0 || count[6] != 0 || count[16] != 0 || count[18] != 0) {
                fail("第二轮不该重拉 blob，BLOB_REQ=" + count[5] + " CHUNK_INDEX_REQ=" + count[16]);
            }
            System.out.println("round 2: cached, no requests");
            free.invokeExact(peer);
            free.invokeExact(authority);
            authority = (long) open.invokeExact(wasm, 1, MemorySegment.NULL);

            Path victim = firstCacheFile(cacheDir);
            Files.write(victim, new byte[] {1, 2, 3});
            Arrays.fill(count, 0);
            peer = (long) open.invokeExact(wasm, 0, cachePath);
            runHandshake(peer, authority, arena, outLen);
            require(peer, authority, 5, 1);
            if (count[5] != 0 || count[16] != 1 || count[17] != 1 || count[18] != 0) {
                fail("改坏一个缓存文件后应只补一个 blob，CHUNK_INDEX_REQ=" + count[16]
                        + " CHUNK_REQ=" + count[18] + " BLOB_REQ=" + count[5]);
            }
            if (Files.size(victim) <= 3) {
                fail("坏缓存没有被重拉的内容替换");
            }
            System.out.println("round 3: corrupt entry rebuilt from local chunks, CHUNK_INDEX_REQ=1 CHUNK_REQ=0");

            try {
                handle(peer, new byte[] {1, 2, 3}, arena, outLen);
                fail("坏帧没有被拒绝");
            } catch (IllegalStateException expected) {
                System.out.println("bad frame rejected: " + expected.getMessage());
            }
            int assetCount = countAssets(peer, arena, outLen);
            if (assetCount != 1) {
                fail("清单里应有 1 个资产，实际 " + assetCount);
            }
            System.out.println("assets=1");
            reportAssets(peer, authority, arena, outLen);
            require(peer, authority, 5, 1);
            Arrays.fill(count, 0);
            localAuthority(peer, authority, arena, outLen);
            require(peer, authority, 5, 1);
            // 交接回环：另一个加入方会话单独握手到 Ready，两个加入方之间互喂对等通道帧。
            long authority2 = (long) open.invokeExact(wasm, 1, MemorySegment.NULL);
            if (authority2 == 0) {
                fail("创建第二个权威会话失败: " + lastError());
            }
            long peer2 = (long) open.invokeExact(wasm, 0, cachePath);
            if (peer2 == 0) {
                fail("创建第二个加入方会话失败: " + lastError());
            }
            runHandshake(peer2, authority2, arena, outLen);
            require(peer2, authority2, 5, 1);
            handover(peer, peer2, arena, outLen);
            handoverC1(peer, peer2, arena, outLen);
            free.invokeExact(peer2);
            free.invokeExact(authority2);
            free.invokeExact(peer);
            free.invokeExact(authority);
            int gone = (byte) status.invokeExact(peer) & 0xff;
            if (gone != 255) {
                fail("释放后的会话状态应为 255，得到 " + gone);
            }
            clientCacheBudget(wasm, cachePath, cacheDir, tempRoot, arena, outLen);
            System.out.println("cache roundtrip ok");
        } finally {
            deleteCache(tempRoot);
        }
    }

    /** 两个已 Ready 的加入方之间走一轮 HANDOVER_PREPARE → HANDOVER_READY → HANDOVER_COMMIT。 */
    private static void handover(long sender, long receiver, Arena arena, MemorySegment outLen)
            throws Throwable {
        byte[] entity = new byte[16];
        for (int i = 0; i < entity.length; i++) {
            entity[i] = (byte) (0x40 + i);
        }
        byte[] state = new byte[1000];
        for (int i = 0; i < state.length; i++) {
            state[i] = (byte) (i * 7);
        }
        MemorySegment entitySeg = arena.allocateFrom(ValueLayout.JAVA_BYTE, entity);
        MemorySegment stateSeg = arena.allocateFrom(ValueLayout.JAVA_BYTE, state);
        MemorySegment accepted = arena.allocate(ValueLayout.JAVA_BYTE);
        outLen.set(ValueLayout.JAVA_INT, 0, 0);
        MemorySegment buf = (MemorySegment) handoverBeginFn.invokeExact(sender, 4L, 5L,
                entitySeg, stateSeg, state.length, accepted, outLen);
        List<byte[]> fromSender = unpack(buf, outLen, arena);
        if ((accepted.get(ValueLayout.JAVA_BYTE, 0) & 0xff) != 1) {
            fail("交接没有发出 PREPARE");
        }
        if (fromSender.size() != 1 || frameType(fromSender.get(0)) != 13) {
            fail("应产出 1 帧 HANDOVER_PREPARE，实际 " + fromSender.size());
        }
        if (frozenState(sender, entitySeg) != 1) {
            fail("发出 PREPARE 后发送方应冻结实体");
        }
        List<byte[]> fromReceiver = relayPeerFrames(receiver, fromSender, arena, outLen);
        if (fromReceiver.size() != 1 || frameType(fromReceiver.get(0)) != 14) {
            fail("接收方应回 1 帧 HANDOVER_READY，实际 " + fromReceiver.size());
        }
        List<byte[]> commits = relayPeerFrames(sender, fromReceiver, arena, outLen);
        if (commits.size() != 1 || frameType(commits.get(0)) != 15) {
            fail("发送方应产出 1 帧 HANDOVER_COMMIT，实际 " + commits.size());
        }
        List<byte[]> afterCommit = relayPeerFrames(receiver, commits, arena, outLen);
        if (!afterCommit.isEmpty()) {
            fail("接管后不该再有对等帧");
        }
        if ((int) adoptedCountFn.invokeExact(receiver) != 1) {
            fail("接管结果没有进接收方队列");
        }
        if (frozenState(sender, entitySeg) != 0 || frozenState(receiver, entitySeg) != 0) {
            fail("提交后双方都应解冻");
        }
        outLen.set(ValueLayout.JAVA_INT, 0, 0);
        MemorySegment raw = (MemorySegment) takeAdoptedFn.invokeExact(receiver, outLen);
        int rawLen = outLen.get(ValueLayout.JAVA_INT, 0);
        if (raw.equals(MemorySegment.NULL) || rawLen < 1 + 16 + 2 + state.length) {
            fail("取接管结果失败，长度 " + rawLen);
        }
        byte[] packed = raw.reinterpret(rawLen).toArray(ValueLayout.JAVA_BYTE);
        freeBytes.invokeExact(raw, rawLen);
        if (packed[0] != 1 || packed[1 + 16] != (byte) 0xe8 || packed[1 + 17] != 0x07) {
            fail("接管结果的头不对");
        }
        for (int i = 0; i < entity.length; i++) {
            if (packed[1 + i] != entity[i]) {
                fail("接管结果里的实体标识不对");
            }
        }
        int cursor = 1 + 16 + 2 + state.length;
        long lastTick = 0;
        for (int shift = 0; shift < 64; shift += 7) {
            if (cursor >= packed.length) {
                fail("接管结果没有最后 tick");
            }
            int next = packed[cursor++] & 0xff;
            lastTick |= (long) (next & 0x7f) << shift;
            if ((next & 0x80) == 0) {
                break;
            }
        }
        if (cursor != packed.length - 1) {
            fail("接管结果尾部应是最后 tick 加一个补 tick 数，剩 " + (packed.length - cursor) + " 字节");
        }
        int catchUp = packed[cursor] & 0xff;
        if ((int) adoptedCountFn.invokeExact(receiver) != 0) {
            fail("取走接管结果后队列应为空");
        }
        // 再开一笔发端交接然后撤销：冻结计数回到 0，再撤销同一实体没有可撤的。
        byte[] other = new byte[16];
        other[0] = 0x77;
        MemorySegment otherSeg = arena.allocateFrom(ValueLayout.JAVA_BYTE, other);
        outLen.set(ValueLayout.JAVA_INT, 0, 0);
        MemorySegment second = (MemorySegment) handoverBeginFn.invokeExact(sender, 8L, 9L,
                otherSeg, stateSeg, state.length, accepted, outLen);
        freeBytes.invokeExact(second, outLen.get(ValueLayout.JAVA_INT, 0));
        if ((accepted.get(ValueLayout.JAVA_BYTE, 0) & 0xff) != 1
                || frozenState(sender, otherSeg) != 1) {
            fail("第二笔交接没有冻住实体");
        }
        if ((int) handoverCancelFn.invokeExact(sender, otherSeg) != 1
                || frozenState(sender, otherSeg) != 0) {
            fail("撤销发端交接后应解冻");
        }
        if ((int) handoverCancelFn.invokeExact(sender, otherSeg) != 0) {
            fail("没有在途交接时撤销应返回 0");
        }
        System.out.println("handover loopback: PREPARE -> READY -> COMMIT, adopted=1, taken="
                + rawLen + " bytes, last_tick=" + lastTick + ", catch_up=" + catchUp
                + ", frozen/cancel ok");
    }

    private static int frozenState(long session, MemorySegment entity) throws Throwable {
        return (int) handoverFrozenFn.invokeExact(session, entity);
    }

    /** 两个加入方通过真实 TCP 的 C1 链路互发 HANDOVER 帧。 */
    private static void handoverC1(long sender, long receiver, Arena arena, MemorySegment outLen)
            throws Throwable {
        List<byte[]> announced = c1Listen(receiver, arena, outLen);
        if (announced.size() != 1 || frameType(announced.get(0)) != 35) {
            fail("C1 监听后应产出 1 帧 PEER_ENDPOINT，实际 " + announced.size());
        }
        String endpoint = null;
        for (String candidate : c1Endpoints(receiver, arena, outLen)) {
            if (candidate.startsWith("127.0.0.1:")) {
                endpoint = candidate;
                break;
            }
        }
        if (endpoint == null) {
            fail("C1 监听没有给出回环地址");
        }
        int started = (int) c1ConnectFn.invokeExact(sender, arena.allocateFrom(endpoint));
        if (started != 1) {
            fail("C1 拨号没有发起: " + c1Error(sender, arena, outLen));
        }
        boolean connected = false;
        for (int i = 0; i < 250; i++) {
            int senderStatus = (int) c1StatusFn.invokeExact(sender);
            int receiverStatus = (int) c1StatusFn.invokeExact(receiver);
            if ((senderStatus & 2) != 0 && (receiverStatus & 2) != 0) {
                connected = true;
                break;
            }
            Thread.sleep(20);
        }
        if (!connected) {
            fail("C1 握手没有完成: " + c1Error(sender, arena, outLen) + " / "
                    + c1Error(receiver, arena, outLen));
        }
        if (!c1Peers(sender, arena, outLen).isEmpty()) {
            fail("没有目录时 C1 对等方列表应为空");
        }
        byte[] entity = new byte[16];
        for (int i = 0; i < entity.length; i++) {
            entity[i] = (byte) (0x60 + i);
        }
        byte[] state = new byte[600];
        for (int i = 0; i < state.length; i++) {
            state[i] = (byte) (i * 3);
        }
        MemorySegment entitySeg = arena.allocateFrom(ValueLayout.JAVA_BYTE, entity);
        MemorySegment stateSeg = arena.allocateFrom(ValueLayout.JAVA_BYTE, state);
        MemorySegment accepted = arena.allocate(ValueLayout.JAVA_BYTE);
        outLen.set(ValueLayout.JAVA_INT, 0, 0);
        MemorySegment buf = (MemorySegment) handoverBeginFn.invokeExact(sender, 6L, 7L,
                entitySeg, stateSeg, state.length, accepted, outLen);
        List<byte[]> fromSender = unpack(buf, outLen, arena);
        if ((accepted.get(ValueLayout.JAVA_BYTE, 0) & 0xff) != 1
                || fromSender.size() != 1 || frameType(fromSender.get(0)) != 13) {
            fail("C1 交接没有产出 HANDOVER_PREPARE");
        }
        for (byte[] frame : fromSender) {
            if ((int) c1SendFn.invokeExact(sender,
                    arena.allocateFrom(ValueLayout.JAVA_BYTE, frame), frame.length) != 1) {
                fail("C1 发送 HANDOVER_PREPARE 失败: " + c1Error(sender, arena, outLen));
            }
        }
        for (int round = 0; round < 200; round++) {
            tick(receiver, arena, outLen);
            tick(sender, arena, outLen);
            tick(receiver, arena, outLen);
            if ((int) adoptedCountFn.invokeExact(receiver) == 1) {
                break;
            }
            Thread.sleep(10);
        }
        if ((int) adoptedCountFn.invokeExact(receiver) != 1) {
            fail("C1 交接没有完成: " + c1Error(sender, arena, outLen)
                    + " / " + c1Error(receiver, arena, outLen));
        }
        outLen.set(ValueLayout.JAVA_INT, 0, 0);
        MemorySegment raw = (MemorySegment) takeAdoptedFn.invokeExact(receiver, outLen);
        int rawLen = outLen.get(ValueLayout.JAVA_INT, 0);
        byte[] packed = raw.reinterpret(rawLen).toArray(ValueLayout.JAVA_BYTE);
        freeBytes.invokeExact(raw, rawLen);
        if (packed[0] != 1 || packed.length < 1 + 16) {
            fail("C1 接管的解包长度不对");
        }
        for (int i = 0; i < entity.length; i++) {
            if (packed[1 + i] != entity[i]) {
                fail("C1 接管的实体标识不对");
            }
        }
        c1Stop(receiver);
        c1Stop(sender);
        System.out.println("c1 handover: PEER_ENDPOINT -> listen/connect -> PREPARE/READY/COMMIT ok");
    }

    private static List<byte[]> c1Listen(long session, Arena arena, MemorySegment outLen)
            throws Throwable {
        outLen.set(ValueLayout.JAVA_INT, 0, 0);
        MemorySegment buf = (MemorySegment) c1ListenFn.invokeExact(session, outLen);
        return unpack(buf, outLen, arena);
    }

    private static List<String> c1Endpoints(long session, Arena arena, MemorySegment outLen)
            throws Throwable {
        outLen.set(ValueLayout.JAVA_INT, 0, 0);
        MemorySegment buf = (MemorySegment) c1EndpointsFn.invokeExact(session, outLen);
        return unpackStrings(buf, outLen, arena);
    }

    private static List<byte[]> c1Peers(long session, Arena arena, MemorySegment outLen)
            throws Throwable {
        outLen.set(ValueLayout.JAVA_INT, 0, 0);
        MemorySegment buf = (MemorySegment) c1PeersFn.invokeExact(session, outLen);
        int len = outLen.get(ValueLayout.JAVA_INT, 0);
        if (buf.equals(MemorySegment.NULL)) {
            throw new IllegalStateException(lastError());
        }
        byte[] all = buf.reinterpret(len).toArray(ValueLayout.JAVA_BYTE);
        freeBytes.invokeExact(buf, len);
        ByteBuffer in = ByteBuffer.wrap(all).order(ByteOrder.LITTLE_ENDIAN);
        int count = in.getInt();
        List<byte[]> players = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            byte[] player = new byte[16];
            in.get(player);
            int endpointCount = in.getInt();
            for (int j = 0; j < endpointCount; j++) {
                int size = in.getInt();
                in.position(in.position() + size);
            }
            players.add(player);
        }
        return players;
    }

    private static List<String> unpackStrings(MemorySegment buf, MemorySegment outLen, Arena arena)
            throws Throwable {
        int len = outLen.get(ValueLayout.JAVA_INT, 0);
        if (buf.equals(MemorySegment.NULL)) {
            throw new IllegalStateException(lastError());
        }
        byte[] all = buf.reinterpret(len).toArray(ValueLayout.JAVA_BYTE);
        freeBytes.invokeExact(buf, len);
        ByteBuffer in = ByteBuffer.wrap(all).order(ByteOrder.LITTLE_ENDIAN);
        int count = in.getInt();
        List<String> values = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            int size = in.getInt();
            byte[] text = new byte[size];
            in.get(text);
            values.add(new String(text, java.nio.charset.StandardCharsets.UTF_8));
        }
        return values;
    }

    private static String c1Error(long session, Arena arena, MemorySegment outLen) throws Throwable {
        outLen.set(ValueLayout.JAVA_INT, 0, 0);
        MemorySegment buf = (MemorySegment) c1ErrorFn.invokeExact(session, outLen);
        int len = outLen.get(ValueLayout.JAVA_INT, 0);
        if (buf.equals(MemorySegment.NULL)) {
            return "(错误指针为空)";
        }
        byte[] all = buf.reinterpret(len).toArray(ValueLayout.JAVA_BYTE);
        freeBytes.invokeExact(buf, len);
        return new String(all, java.nio.charset.StandardCharsets.UTF_8);
    }

    private static void c1Stop(long session) throws Throwable {
        c1StopFn.invokeExact(session);
    }

    /** 客户端缓存预算：预算低于缓存总量时只删未引用且超过保留期的对象，清单资产保留。 */
    private static void clientCacheBudget(MemorySegment wasm, MemorySegment cachePath, Path cacheDir,
            Path tempRoot, Arena arena, MemorySegment outLen) throws Throwable {
        byte[] stale = "stale-cache-entry".getBytes(StandardCharsets.UTF_8);
        String staleHex = hex(MessageDigest.getInstance("SHA-256").digest(stale));
        Path stalePath = cacheDir.resolve(staleHex);
        Files.write(stalePath, stale);
        Files.setLastModifiedTime(stalePath, FileTime.fromMillis(System.currentTimeMillis() - 600_000));
        Path budgetFile = tempRoot.resolve("cache-budget");
        Files.writeString(budgetFile, "1\n");

        long authority = (long) open.invokeExact(wasm, 1, MemorySegment.NULL);
        if (authority == 0) {
            fail("创建缓存预算测试的权威会话失败: " + lastError());
        }
        long peer = (long) open.invokeExact(wasm, 0, cachePath);
        if (peer == 0) {
            fail("创建缓存预算测试的加入方会话失败: " + lastError());
        }
        runHandshake(peer, authority, arena, outLen);
        require(peer, authority, 5, 1);
        for (int i = 0; i < 650; i++) {
            tick(peer, arena, outLen);
        }
        if (Files.exists(stalePath)) {
            fail("预算清理没有删掉未引用的旧缓存对象");
        }
        String assetHex = hex(MessageDigest.getInstance("SHA-256")
                .digest("asset-bytes".getBytes(StandardCharsets.UTF_8)));
        if (!Files.exists(cacheDir.resolve(assetHex))) {
            fail("预算清理删掉了清单里的资产 blob");
        }
        free.invokeExact(peer);
        free.invokeExact(authority);
        System.out.println("client cache budget ok");
    }

    private static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            out.append(String.format("%02x", b));
        }
        return out.toString();
    }

    private static List<byte[]> relayPeerFrames(long session, List<byte[]> frames, Arena arena,
            MemorySegment outLen) throws Throwable {
        List<byte[]> out = new ArrayList<>();
        for (byte[] frame : frames) {
            MemorySegment input = arena.allocateFrom(ValueLayout.JAVA_BYTE, frame);
            outLen.set(ValueLayout.JAVA_INT, 0, 0);
            MemorySegment buf = (MemorySegment) handlePeerFn.invokeExact(session, input,
                    frame.length, outLen);
            out.addAll(unpack(buf, outLen, arena));
        }
        return out;
    }

    private static int frameType(byte[] frame) {
        return (frame[4] & 0xff) | ((frame[5] & 0xff) << 8);
    }

    /** 本机权威：喂一个区块快照、落初始检查点，再推进一 tick 发出状态增量。 */
    private static void localAuthority(long peer, long authority, Arena arena, MemorySegment outLen)
            throws Throwable {
        byte[] state = new byte[32];
        for (int i = 0; i < state.length; i++) {
            state[i] = (byte) (i + 1);
        }
        byte[] blob = new byte[64];
        for (int i = 0; i < blob.length; i++) {
            blob[i] = (byte) i;
        }
        MemorySegment stateSeg = arena.allocateFrom(ValueLayout.JAVA_BYTE, state);
        MemorySegment blobSeg = arena.allocateFrom(ValueLayout.JAVA_BYTE, blob);
        MemorySegment accepted = arena.allocate(ValueLayout.JAVA_BYTE);
        List<byte[]> frames = localChunk(peer, 0, 0, 0, 0, stateSeg, blobSeg, blob.length,
                accepted, arena, outLen);
        if ((accepted.get(ValueLayout.JAVA_BYTE, 0) & 0xff) != 1) {
            fail("本机权威没有收下区块快照");
        }
        Long epoch = localEpoch(peer, 0, 0);
        if (epoch == null || epoch != 1L) {
            fail("本机权威接管的 epoch 应为 1，实际 " + epoch);
        }
        if (localEpoch(peer, 9, 9) != null) {
            fail("没有接管的区域不应给出 epoch");
        }
        relay(peer, authority, frames, arena, outLen);
        frames = localCommit(peer, 0, 0, accepted, arena, outLen);
        if ((accepted.get(ValueLayout.JAVA_BYTE, 0) & 0xff) != 1) {
            fail("本机权威没有落初始检查点");
        }
        if (!hasType(frames, 11)) {
            fail("初始检查点没有发出 CHECKPOINT_TIPS");
        }
        relay(peer, authority, frames, arena, outLen);
        if (count[5] == 0) {
            fail("权威没有向本机权威拉检查点 tree");
        }
        if (count[6] == 0) {
            fail("本机权威没有送出 blob");
        }
        // 没有区块变化时推进 tick 不发空增量。
        for (int i = 0; i < 3; i++) {
            List<byte[]> idle = tick(peer, arena, outLen);
            if (hasType(idle, 12)) {
                fail("没有区块变化时不应发 STATE_DELTA");
            }
            relay(peer, authority, idle, arena, outLen);
        }
        // 喂一个变化后，下一条 tick 才发增量。
        byte[] state2 = new byte[32];
        for (int i = 0; i < state2.length; i++) {
            state2[i] = (byte) (i + 2);
        }
        byte[] blob2 = new byte[64];
        for (int i = 0; i < blob2.length; i++) {
            blob2[i] = (byte) (i + 1);
        }
        MemorySegment stateSeg2 = arena.allocateFrom(ValueLayout.JAVA_BYTE, state2);
        MemorySegment blobSeg2 = arena.allocateFrom(ValueLayout.JAVA_BYTE, blob2);
        List<byte[]> changed = localChunk(peer, 0, 0, 1, 0, stateSeg2, blobSeg2, blob2.length,
                accepted, arena, outLen);
        if ((accepted.get(ValueLayout.JAVA_BYTE, 0) & 0xff) != 1) {
            fail("本机权威没有收下变更的区块快照");
        }
        relay(peer, authority, changed, arena, outLen);
        for (int i = 0; i < 3 && count[12] == 0; i++) {
            List<byte[]> afterTick = tick(peer, arena, outLen);
            relay(peer, authority, afterTick, arena, outLen);
        }
        if (count[12] == 0) {
            fail("本机权威在区块变化后没有发 STATE_DELTA");
        }
        System.out.println("local authority: checkpoint tip + state delta ok");
    }

    private static void relay(long peer, long authority, List<byte[]> initial, Arena arena,
            MemorySegment outLen) throws Throwable {
        ArrayDeque<byte[]> toAuthority = new ArrayDeque<>(initial);
        ArrayDeque<byte[]> toPeer = new ArrayDeque<>();
        for (int round = 0; round < 256 && (!toAuthority.isEmpty() || !toPeer.isEmpty()); round++) {
            while (!toAuthority.isEmpty()) {
                toPeer.addAll(handle(authority, toAuthority.poll(), arena, outLen));
            }
            while (!toPeer.isEmpty()) {
                toAuthority.addAll(handle(peer, toPeer.poll(), arena, outLen));
            }
        }
    }

    private static Long localEpoch(long session, int regionX, int regionZ) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment epoch = arena.allocate(ValueLayout.JAVA_LONG);
            int known = (int) localEpochFn.invokeExact(session, regionX, regionZ, epoch);
            if (known < 0) {
                throw new IllegalStateException(lastError());
            }
            return known != 0 ? epoch.get(ValueLayout.JAVA_LONG, 0) : null;
        }
    }

    private static List<byte[]> localChunk(long session, int regionX, int regionZ, int chunkX,
            int chunkZ, MemorySegment state, MemorySegment blob, int blobLen, MemorySegment accepted,
            Arena arena, MemorySegment outLen) throws Throwable {
        outLen.set(ValueLayout.JAVA_INT, 0, 0);
        MemorySegment buf = (MemorySegment) localChunkFn.invokeExact(session, regionX, regionZ,
                chunkX, chunkZ, state, blob, blobLen, accepted, outLen);
        return unpack(buf, outLen, arena);
    }

    private static List<byte[]> localCommit(long session, int regionX, int regionZ,
            MemorySegment accepted, Arena arena, MemorySegment outLen) throws Throwable {
        outLen.set(ValueLayout.JAVA_INT, 0, 0);
        MemorySegment buf = (MemorySegment) localCommitFn.invokeExact(session, regionX, regionZ,
                accepted, outLen);
        return unpack(buf, outLen, arena);
    }

    private static boolean hasType(List<byte[]> frames, int type) {
        for (byte[] frame : frames) {
            int got = (frame[4] & 0xff) | ((frame[5] & 0xff) << 8);
            if (got == type) {
                return true;
            }
        }
        return false;
    }

    private static void runHandshake(long peer, long authority, Arena arena, MemorySegment outLen)
            throws Throwable {
        ArrayDeque<byte[]> toAuthority = new ArrayDeque<>(start(peer, arena, outLen));
        ArrayDeque<byte[]> toPeer = new ArrayDeque<>();
        for (int round = 0; round < 1024 && (!toAuthority.isEmpty() || !toPeer.isEmpty()); round++) {
            while (!toAuthority.isEmpty()) {
                toPeer.addAll(handle(authority, toAuthority.poll(), arena, outLen));
            }
            while (!toPeer.isEmpty()) {
                toAuthority.addAll(handle(peer, toPeer.poll(), arena, outLen));
            }
        }
    }

    private static void tick40(long peer, long authority, Arena arena, MemorySegment outLen)
            throws Throwable {
        for (int i = 0; i < 40; i++) {
            for (byte[] frame : tick(peer, arena, outLen)) {
                feed(authority, frame, arena, outLen);
            }
        }
    }

    private static void require(long peer, long authority, int peerState, int authorityState)
            throws Throwable {
        int gotPeer = (byte) status.invokeExact(peer) & 0xff;
        int gotAuthority = (byte) status.invokeExact(authority) & 0xff;
        if (gotPeer != peerState || gotAuthority != authorityState) {
            fail("状态不对: peer=" + gotPeer + " authority=" + gotAuthority
                    + "，期望 " + peerState + "/" + authorityState);
        }
    }

    private static int countAssets(long session, Arena arena, MemorySegment outLen)
            throws Throwable {
        outLen.set(ValueLayout.JAVA_INT, 0, 0);
        MemorySegment buffer = (MemorySegment) assets.invokeExact(session, outLen);
        int length = outLen.get(ValueLayout.JAVA_INT, 0);
        if (buffer.equals(MemorySegment.NULL)) {
            throw new IllegalStateException(lastError());
        }
        byte[] all = buffer.reinterpret(length).toArray(ValueLayout.JAVA_BYTE);
        freeBytes.invokeExact(buffer, length);
        ByteBuffer in = ByteBuffer.wrap(all).order(ByteOrder.LITTLE_ENDIAN);
        int count = in.getInt();
        for (int i = 0; i < count; i++) {
            int size = in.getInt();
            in.position(in.position() + size);
            if (size != 32) {
                fail("资产 id 应为 32 字节");
            }
        }
        return count;
    }

    private static void reportAssets(long peer, long authority, Arena arena, MemorySegment outLen)
            throws Throwable {
        MemorySegment detail = arena.allocateFrom("");
        outLen.set(ValueLayout.JAVA_INT, 0, 0);
        MemorySegment buf = (MemorySegment) report.invokeExact(peer, 1, detail, outLen);
        List<byte[]> frames = unpack(buf, outLen, arena);
        if (frames.size() != 1) {
            fail("资源包状态回报应产生 1 帧，实际 " + frames.size());
        }
        if (count[10] != 1) {
            fail("没有收到 ASSET_REPORT");
        }
        feed(authority, frames.get(0), arena, outLen);
        System.out.println("asset report ok");
    }

    private static long countCacheFiles(Path dir) throws Exception {
        try (Stream<Path> files = Files.list(dir)) {
            return files.filter(Files::isRegularFile).count();
        }
    }

    private static Path firstCacheFile(Path dir) throws Exception {
        try (Stream<Path> files = Files.list(dir)) {
            return files.filter(Files::isRegularFile).findFirst().orElseThrow();
        }
    }

    private static void deleteCache(Path dir) {
        try (Stream<Path> walk = Files.walk(dir)) {
            for (Path path : walk.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(path);
            }
        } catch (Exception ignored) {
            // 清理失败不影响测试结论
        }
    }

    private static void feed(long session, byte[] frame, Arena arena, MemorySegment outLen)
            throws Throwable {
        List<byte[]> replies = handle(session, frame, arena, outLen);
        if (!replies.isEmpty()) {
            fail("TICK_DIGEST 不应有回包");
        }
    }

    private static List<byte[]> start(long session, Arena arena, MemorySegment outLen)
            throws Throwable {
        outLen.set(ValueLayout.JAVA_INT, 0, 0);
        MemorySegment buf = (MemorySegment) start.invokeExact(session, outLen);
        return unpack(buf, outLen, arena);
    }

    private static List<byte[]> tick(long session, Arena arena, MemorySegment outLen)
            throws Throwable {
        outLen.set(ValueLayout.JAVA_INT, 0, 0);
        MemorySegment buf = (MemorySegment) tick.invokeExact(session, outLen);
        return unpack(buf, outLen, arena);
    }

    private static List<byte[]> handle(long session, byte[] frame, Arena arena, MemorySegment outLen)
            throws Throwable {
        MemorySegment input = arena.allocateFrom(ValueLayout.JAVA_BYTE, frame);
        outLen.set(ValueLayout.JAVA_INT, 0, 0);
        MemorySegment buf = (MemorySegment) handle.invokeExact(session, input, frame.length, outLen);
        return unpack(buf, outLen, arena);
    }

    private static List<byte[]> unpack(MemorySegment buf, MemorySegment outLen, Arena arena)
            throws Throwable {
        int len = outLen.get(ValueLayout.JAVA_INT, 0);
        if (buf.equals(MemorySegment.NULL)) {
            throw new IllegalStateException(lastError());
        }
        byte[] all = buf.reinterpret(len).toArray(ValueLayout.JAVA_BYTE);
        freeBytes.invokeExact(buf, len);
        ByteBuffer in = ByteBuffer.wrap(all).order(ByteOrder.LITTLE_ENDIAN);
        int n = in.getInt();
        List<byte[]> frames = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            int bytes = in.getInt();
            byte[] frame = new byte[bytes];
            in.get(frame);
            int type = (frame[4] & 0xff) | ((frame[5] & 0xff) << 8);
            if (type >= 1 && type < count.length) {
                count[type]++;
            }
            frames.add(frame);
        }
        return frames;
    }

    private static String lastError() throws Throwable {
        MemorySegment text = (MemorySegment) lastError.invokeExact();
        if (text.equals(MemorySegment.NULL)) {
            return "(没有错误信息)";
        }
        return text.reinterpret(Long.MAX_VALUE).getString(0);
    }

    private static void fail(String message) {
        System.err.println("失败: " + message);
        System.exit(1);
    }
}
