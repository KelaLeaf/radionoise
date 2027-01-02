package dev.radionoise;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** 通过 FFM 调原生宿主里的加入方会话。所有调用走客户端主线程。 */
final class NativePeer implements AutoCloseable {
    private static final Linker LINKER = Linker.nativeLinker();
    private static MethodHandle open;
    private static MethodHandle start;
    private static MethodHandle handle;
    private static MethodHandle tick;
    private static MethodHandle assets;
    private static MethodHandle reportAssets;
    private static MethodHandle fetchProgress;
    private static MethodHandle setFocus;
    private static MethodHandle setStateHash;
    private static MethodHandle setDigestCounts;
    private static MethodHandle serverCaps;
    private static MethodHandle localChunk;
    private static MethodHandle localCommit;
    private static MethodHandle localEpoch;
    private static MethodHandle handoverBegin;
    private static MethodHandle handoverFrozen;
    private static MethodHandle handoverCancel;
    private static MethodHandle handlePeerFrame;
    private static MethodHandle adoptedCount;
    private static MethodHandle takeAdopted;
    private static MethodHandle takeRollback;
    private static MethodHandle c1Listen;
    private static MethodHandle c1Connect;
    private static MethodHandle c1Target;
    private static MethodHandle c1Send;
    private static MethodHandle c1Status;
    private static MethodHandle c1Endpoints;
    private static MethodHandle c1Peers;
    private static MethodHandle c1Error;
    private static MethodHandle c1Stop;
    private static MethodHandle status;
    private static MethodHandle free;
    private static MethodHandle freeBytes;
    private static MethodHandle lastError;
    private static Path wasmPath;
    private static boolean loaded;

    private final long session;

    private NativePeer(long session) {
        this.session = session;
    }

    /** 加载原生库并记下组件路径；返回空串表示成功，否则是失败原因。重复调用返回第一次的结果。 */
    static synchronized String load(Path nativeLibrary, Path coreWasm) {
        if (loaded) {
            return "";
        }
        loaded = true;
        if (!Files.isRegularFile(nativeLibrary)) {
            return "找不到原生库 " + nativeLibrary;
        }
        if (!Files.isRegularFile(coreWasm)) {
            return "找不到核心组件 " + coreWasm;
        }
        try {
            SymbolLookup lookup = SymbolLookup.libraryLookup(nativeLibrary, Arena.global());
            open = LINKER.downcallHandle(lookup.find("rn_session_new_for_server").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
                            ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
            start = LINKER.downcallHandle(lookup.find("rn_session_start").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
            handle = LINKER.downcallHandle(lookup.find("rn_session_handle_frame").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
            tick = LINKER.downcallHandle(lookup.find("rn_session_tick").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
            assets = LINKER.downcallHandle(lookup.find("rn_session_assets").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
            reportAssets = LINKER.downcallHandle(lookup.find("rn_session_report_assets").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                            ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
            fetchProgress = LINKER.downcallHandle(lookup.find("rn_session_fetch_progress").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS, ValueLayout.ADDRESS));
            setFocus = LINKER.downcallHandle(lookup.find("rn_session_set_focus").orElseThrow(),
                    FunctionDescriptor.ofVoid(ValueLayout.JAVA_LONG,
                            ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
            setStateHash = LINKER.downcallHandle(lookup.find("rn_session_set_state_hash").orElseThrow(),
                    FunctionDescriptor.ofVoid(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT,
                            ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
            setDigestCounts = LINKER.downcallHandle(lookup.find("rn_session_set_digest_counts").orElseThrow(),
                    FunctionDescriptor.ofVoid(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT,
                            ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
                            ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG));
            serverCaps = LINKER.downcallHandle(lookup.find("rn_session_server_caps").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG));
            localChunk = LINKER.downcallHandle(lookup.find("rn_session_local_chunk").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                            ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                            ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
                            ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
            localCommit = LINKER.downcallHandle(lookup.find("rn_session_local_commit").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                            ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS));
            localEpoch = LINKER.downcallHandle(lookup.find("rn_session_local_epoch").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
                            ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
            handoverBegin = LINKER.downcallHandle(lookup.find("rn_session_handover_begin").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                            ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
                            ValueLayout.ADDRESS));
            handoverFrozen = LINKER.downcallHandle(lookup.find("rn_session_handover_frozen").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS));
            handoverCancel = LINKER.downcallHandle(lookup.find("rn_session_handover_cancel").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS));
            handlePeerFrame = LINKER.downcallHandle(lookup.find("rn_session_handle_peer_frame").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
            adoptedCount = LINKER.downcallHandle(lookup.find("rn_session_adopted_count").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG));
            takeAdopted = LINKER.downcallHandle(lookup.find("rn_session_take_adopted").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS));
            takeRollback = LINKER.downcallHandle(lookup.find("rn_session_take_rollback").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS));
            c1Listen = LINKER.downcallHandle(lookup.find("rn_session_c1_listen").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS));
            c1Connect = LINKER.downcallHandle(lookup.find("rn_session_c1_connect").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS));
            c1Target = LINKER.downcallHandle(lookup.find("rn_session_c1_target").orElseThrow(),
                    FunctionDescriptor.ofVoid(ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
            c1Send = LINKER.downcallHandle(lookup.find("rn_session_c1_send").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
            c1Status = LINKER.downcallHandle(lookup.find("rn_session_c1_status").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG));
            c1Endpoints = LINKER.downcallHandle(lookup.find("rn_session_c1_endpoints").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS));
            c1Peers = LINKER.downcallHandle(lookup.find("rn_session_c1_peers").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS));
            c1Error = LINKER.downcallHandle(lookup.find("rn_session_c1_error").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_LONG,
                            ValueLayout.ADDRESS));
            c1Stop = LINKER.downcallHandle(lookup.find("rn_session_c1_stop").orElseThrow(),
                    FunctionDescriptor.ofVoid(ValueLayout.JAVA_LONG));
            status = LINKER.downcallHandle(lookup.find("rn_session_status").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_BYTE, ValueLayout.JAVA_LONG));
            free = LINKER.downcallHandle(lookup.find("rn_session_free").orElseThrow(),
                    FunctionDescriptor.ofVoid(ValueLayout.JAVA_LONG));
            freeBytes = LINKER.downcallHandle(lookup.find("rn_bytes_free").orElseThrow(),
                    FunctionDescriptor.ofVoid(ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
            lastError = LINKER.downcallHandle(lookup.find("rn_last_error").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.ADDRESS));
            wasmPath = coreWasm;
            return "";
        } catch (Throwable error) {
            return "加载原生库失败: " + error;
        }
    }

    static NativePeer open(Path cacheDir, String server) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment path = arena.allocateFrom(wasmPath.toString());
            MemorySegment cache = arena.allocateFrom(cacheDir.toString());
            MemorySegment label = arena.allocateFrom(server == null ? "" : server);
            long session = (long) open.invokeExact(path, 0, cache, label);
            if (session == 0) {
                throw new IllegalStateException(lastError());
            }
            return new NativePeer(session);
        }
    }

    List<byte[]> start() throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment outLen = arena.allocate(ValueLayout.JAVA_INT);
            MemorySegment buffer = (MemorySegment) start.invokeExact(session, outLen);
            return unpack(buffer, outLen, arena);
        }
    }

    List<byte[]> handle(byte[] frame) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment input = arena.allocateFrom(ValueLayout.JAVA_BYTE, frame);
            MemorySegment outLen = arena.allocate(ValueLayout.JAVA_INT);
            MemorySegment buffer = (MemorySegment) handle.invokeExact(session, input, frame.length, outLen);
            return unpack(buffer, outLen, arena);
        }
    }

    List<byte[]> tick() throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment outLen = arena.allocate(ValueLayout.JAVA_INT);
            MemorySegment buffer = (MemorySegment) tick.invokeExact(session, outLen);
            return unpack(buffer, outLen, arena);
        }
    }

    List<byte[]> assets() throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment outLen = arena.allocate(ValueLayout.JAVA_INT);
            MemorySegment buffer = (MemorySegment) assets.invokeExact(session, outLen);
            return unpack(buffer, outLen, arena);
        }
    }

    List<byte[]> reportAssets(boolean applied, String detail) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment text = arena.allocateFrom(detail);
            MemorySegment outLen = arena.allocate(ValueLayout.JAVA_INT);
            MemorySegment buffer = (MemorySegment) reportAssets.invokeExact(session,
                    applied ? 1 : 0, text, outLen);
            return unpack(buffer, outLen, arena);
        }
    }

    /** 本轮清单拉取进度：{已收字节, 总字节, 总字节是否完整}。调用失败时前两项为 0。 */
    long[] fetchProgress() throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment done = arena.allocate(ValueLayout.JAVA_LONG);
            MemorySegment total = arena.allocate(ValueLayout.JAVA_LONG);
            int known = (int) fetchProgress.invokeExact(session, done, total);
            return new long[] {
                    done.get(ValueLayout.JAVA_LONG, 0),
                    total.get(ValueLayout.JAVA_LONG, 0),
                    known
            };
        }
    }

    /** 本机权威调用的结果：是否收下与要发出去的帧。 */
    record LocalResult(boolean accepted, List<byte[]> frames) {}

    /** 把一个区块的摘要和快照交给本机权威。 */
    LocalResult localChunk(int regionX, int regionZ, int chunkX, int chunkZ, byte[] state, byte[] blob)
            throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment stateMemory = arena.allocateFrom(ValueLayout.JAVA_BYTE, state);
            MemorySegment blobMemory = arena.allocateFrom(ValueLayout.JAVA_BYTE, blob);
            MemorySegment accepted = arena.allocate(ValueLayout.JAVA_BYTE);
            MemorySegment outLen = arena.allocate(ValueLayout.JAVA_INT);
            MemorySegment buffer = (MemorySegment) localChunk.invokeExact(session,
                    regionX, regionZ, chunkX, chunkZ, stateMemory, blobMemory, blob.length,
                    accepted, outLen);
            return new LocalResult(
                    (accepted.get(ValueLayout.JAVA_BYTE, 0) & 0xff) != 0,
                    unpack(buffer, outLen, arena));
        }
    }

    /** 整区快照喂完后让本机权威落初始检查点。 */
    LocalResult localCommit(int regionX, int regionZ) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment accepted = arena.allocate(ValueLayout.JAVA_BYTE);
            MemorySegment outLen = arena.allocate(ValueLayout.JAVA_INT);
            MemorySegment buffer = (MemorySegment) localCommit.invokeExact(
                    session, regionX, regionZ, accepted, outLen);
            return new LocalResult(
                    (accepted.get(ValueLayout.JAVA_BYTE, 0) & 0xff) != 0,
                    unpack(buffer, outLen, arena));
        }
    }

    /** 本机权威当前接管的区域 epoch；还没接管这个区域时返回 null。 */
    Long localEpoch(int regionX, int regionZ) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment epoch = arena.allocate(ValueLayout.JAVA_LONG);
            int known = (int) localEpoch.invokeExact(session, regionX, regionZ, epoch);
            if (known < 0) {
                throw new IllegalStateException(lastError());
            }
            return known != 0 ? epoch.get(ValueLayout.JAVA_LONG, 0) : null;
        }
    }

    /** 发起边界实体交接：16 字节实体标识、冻结时的状态与起止 epoch；返回是否发出与对等通道帧。 */
    LocalResult handoverBegin(byte[] entity, byte[] state, long fromEpoch, long toEpoch)
            throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment entityMemory = arena.allocateFrom(ValueLayout.JAVA_BYTE, entity);
            MemorySegment stateMemory = arena.allocateFrom(ValueLayout.JAVA_BYTE, state);
            MemorySegment accepted = arena.allocate(ValueLayout.JAVA_BYTE);
            MemorySegment outLen = arena.allocate(ValueLayout.JAVA_INT);
            MemorySegment buffer = (MemorySegment) handoverBegin.invokeExact(session,
                    fromEpoch, toEpoch, entityMemory, stateMemory, state.length, accepted, outLen);
            return new LocalResult(
                    (accepted.get(ValueLayout.JAVA_BYTE, 0) & 0xff) != 0,
                    unpack(buffer, outLen, arena));
        }
    }

    /** 实体是否正因交接被冻结：1 冻结，0 未冻结，-1 出错。 */
    int handoverFrozen(byte[] entity) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            return (int) handoverFrozen.invokeExact(session,
                    arena.allocateFrom(ValueLayout.JAVA_BYTE, entity));
        }
    }

    /** 取消发端交接并解冻：1 撤销了一笔发端交接，0 没有在途发端交接，-1 出错。 */
    int handoverCancel(byte[] entity) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            return (int) handoverCancel.invokeExact(session,
                    arena.allocateFrom(ValueLayout.JAVA_BYTE, entity));
        }
    }

    /** 处理一条对等通道（C1）收到的完整帧，返回要对等通道回出去的帧。 */
    List<byte[]> handlePeerFrame(byte[] frame) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment input = arena.allocateFrom(ValueLayout.JAVA_BYTE, frame);
            MemorySegment outLen = arena.allocate(ValueLayout.JAVA_INT);
            MemorySegment buffer = (MemorySegment) handlePeerFrame.invokeExact(
                    session, input, frame.length, outLen);
            return unpack(buffer, outLen, arena);
        }
    }

    /** 已接管、还没被取走的实体数量。 */
    int adoptedCount() throws Throwable {
        return (int) adoptedCount.invokeExact(session);
    }

    /** 取走全部接管结果，按接管到达顺序。 */
    List<AdoptedEntities.Adopted> takeAdopted() throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment outLen = arena.allocate(ValueLayout.JAVA_INT);
            MemorySegment buffer = (MemorySegment) takeAdopted.invokeExact(session, outLen);
            return AdoptedEntities.decode(unpackBytes(buffer, outLen, arena));
        }
    }

    /** 回填到客户端世界的目标：检查点 tick 与该 tick 的区块快照 blob。 */
    record RollbackTarget(int regionX, int regionZ, long epoch, long tick, List<ChunkBlob> chunks) {}

    record ChunkBlob(int chunkX, int chunkZ, byte[] blob) {}

    /** 取走核心按权威检查点回滚后的回填目标。 */
    List<RollbackTarget> takeRollback() throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment outLen = arena.allocate(ValueLayout.JAVA_INT);
            MemorySegment buffer = (MemorySegment) takeRollback.invokeExact(session, outLen);
            ByteBuffer data = ByteBuffer.wrap(unpackBytes(buffer, outLen, arena)).order(ByteOrder.LITTLE_ENDIAN);
            int count = data.getInt();
            List<RollbackTarget> targets = new ArrayList<>(count);
            for (int i = 0; i < count; i++) {
                int regionX = data.getInt();
                int regionZ = data.getInt();
                long epoch = data.getLong();
                long tick = data.getLong();
                int entryCount = data.getInt();
                List<ChunkBlob> chunks = new ArrayList<>(entryCount);
                for (int j = 0; j < entryCount; j++) {
                    int chunkX = data.getInt();
                    int chunkZ = data.getInt();
                    byte[] blob = new byte[32];
                    data.get(blob);
                    chunks.add(new ChunkBlob(chunkX, chunkZ, blob));
                }
                targets.add(new RollbackTarget(regionX, regionZ, epoch, tick, chunks));
            }
            return targets;
        }
    }

    /** 当前玩家所在区块，核心按它给区块快照的拉取排序。 */
    void setFocus(int x, int z) throws Throwable {
        setFocus.invokeExact(session, x, z);
    }

    /** 上报客户端累计的摘要计数；核心按与上次的差值填入 TICK_DIGEST。 */
    void setDigestCounts(int regionX, int regionZ, long blocksChanged, long entities,
            long fluidTicks, long blockTicks) throws Throwable {
        setDigestCounts.invokeExact(session, regionX, regionZ, blocksChanged, entities,
                fluidTicks, blockTicks);
    }

    /** 上报客户端算出的区域摘要；核心发 TICK_DIGEST 时读这个值。 */
    void setStateHash(int regionX, int regionZ, byte[] hash) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment value = arena.allocateFrom(ValueLayout.JAVA_BYTE, hash);
            setStateHash.invokeExact(session, regionX, regionZ, value);
        }
    }

    /** 清掉某个区域的摘要，核心下一条摘要会跳过这个区域。 */
    void clearStateHash(int regionX, int regionZ) throws Throwable {
        setStateHash.invokeExact(session, regionX, regionZ, MemorySegment.NULL);
    }

    /** 权威目录里的一个对等方：16 字节玩家 id 与它的 C1 候选地址。 */
    record C1Peer(byte[] player, List<String> endpoints, List<Region> regions) {}

    record Region(int x, int z) {}

    /** 启动 C1 监听并上报候选地址，返回要经 C0 发出去的帧。 */
    List<byte[]> c1Listen() throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment outLen = arena.allocate(ValueLayout.JAVA_INT);
            MemorySegment buffer = (MemorySegment) c1Listen.invokeExact(session, outLen);
            return unpack(buffer, outLen, arena);
        }
    }

    /** 拨号到一个对等地址：1 发起，0 已有链路或在连接，-1 失败。 */
    int c1Connect(String endpoint) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            return (int) c1Connect.invokeExact(session, arena.allocateFrom(endpoint));
        }
    }

    /** 只接受这个玩家的 C1 连接；传 null 时不限。 */
    void c1Target(byte[] peer) throws Throwable {
        if (peer == null) {
            c1Target.invokeExact(session, MemorySegment.NULL);
            return;
        }
        try (Arena arena = Arena.ofConfined()) {
            c1Target.invokeExact(session, arena.allocateFrom(ValueLayout.JAVA_BYTE, peer));
        }
    }

    /** 把一条完整帧发到当前 C1 链路：1 已排队，0 没有链路，-1 失败。 */
    int c1Send(byte[] frame) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            return (int) c1Send.invokeExact(session,
                    arena.allocateFrom(ValueLayout.JAVA_BYTE, frame), frame.length);
        }
    }

    /** C1 状态位：bit0 监听中，bit1 已连上。 */
    int c1Status() throws Throwable {
        return (int) c1Status.invokeExact(session);
    }

    List<String> c1Endpoints() throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment outLen = arena.allocate(ValueLayout.JAVA_INT);
            MemorySegment buffer = (MemorySegment) c1Endpoints.invokeExact(session, outLen);
            return unpackStrings(buffer, outLen, arena);
        }
    }

    List<C1Peer> c1Peers() throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment outLen = arena.allocate(ValueLayout.JAVA_INT);
            MemorySegment buffer = (MemorySegment) c1Peers.invokeExact(session, outLen);
            byte[] all = unpackBytes(buffer, outLen, arena);
            ByteBuffer in = ByteBuffer.wrap(all).order(ByteOrder.LITTLE_ENDIAN);
            int count = in.getInt();
            List<C1Peer> peers = new ArrayList<>(count);
            for (int i = 0; i < count; i++) {
                byte[] player = new byte[16];
                in.get(player);
                int endpointCount = in.getInt();
                List<String> endpoints = new ArrayList<>(endpointCount);
                for (int j = 0; j < endpointCount; j++) {
                    byte[] text = new byte[in.getInt()];
                    in.get(text);
                    endpoints.add(new String(text, java.nio.charset.StandardCharsets.UTF_8));
                }
                int regionCount = in.getInt();
                List<Region> regions = new ArrayList<>(regionCount);
                for (int j = 0; j < regionCount; j++) {
                    regions.add(new Region(in.getInt(), in.getInt()));
                }
                peers.add(new C1Peer(player, endpoints, regions));
            }
            return peers;
        }
    }

    String c1Error() throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment outLen = arena.allocate(ValueLayout.JAVA_INT);
            MemorySegment buffer = (MemorySegment) c1Error.invokeExact(session, outLen);
            int length = outLen.get(ValueLayout.JAVA_INT, 0);
            if (buffer.equals(MemorySegment.NULL)) {
                return "";
            }
            byte[] all = buffer.reinterpret(length).toArray(ValueLayout.JAVA_BYTE);
            freeBytes.invokeExact(buffer, length);
            return new String(all, java.nio.charset.StandardCharsets.UTF_8);
        }
    }

    void c1Stop() throws Throwable {
        c1Stop.invokeExact(session);
    }

    private static List<String> unpackStrings(MemorySegment buffer, MemorySegment outLen, Arena arena)
            throws Throwable {
        byte[] all = unpackBytes(buffer, outLen, arena);
        ByteBuffer in = ByteBuffer.wrap(all).order(ByteOrder.LITTLE_ENDIAN);
        int count = in.getInt();
        List<String> values = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            byte[] text = new byte[in.getInt()];
            in.get(text);
            values.add(new String(text, java.nio.charset.StandardCharsets.UTF_8));
        }
        return values;
    }

    /** 服务端在 HELLO_ACK 里给的能力位；还没收到时为 0。 */
    int serverCaps() throws Throwable {
        return (int) serverCaps.invokeExact(session);
    }

    int status() throws Throwable {
        return (byte) status.invokeExact(session) & 0xff;
    }

    @Override
    public void close() {
        try {
            c1Stop.invokeExact(session);
        } catch (Throwable error) {
            RadionoiseMod.LOGGER.warn("[radionoise] failed to stop c1", error);
        }
        try {
            free.invokeExact(session);
        } catch (Throwable error) {
            RadionoiseMod.LOGGER.warn("[radionoise] failed to free session", error);
        }
    }

    private static byte[] unpackBytes(MemorySegment buffer, MemorySegment outLen, Arena arena)
            throws Throwable {
        int length = outLen.get(ValueLayout.JAVA_INT, 0);
        if (buffer.equals(MemorySegment.NULL)) {
            throw new IllegalStateException(lastError());
        }
        byte[] all = buffer.reinterpret(length).toArray(ValueLayout.JAVA_BYTE);
        freeBytes.invokeExact(buffer, length);
        return all;
    }

    private static List<byte[]> unpack(MemorySegment buffer, MemorySegment outLen, Arena arena)
            throws Throwable {
        int length = outLen.get(ValueLayout.JAVA_INT, 0);
        if (buffer.equals(MemorySegment.NULL)) {
            throw new IllegalStateException(lastError());
        }
        byte[] all = buffer.reinterpret(length).toArray(ValueLayout.JAVA_BYTE);
        freeBytes.invokeExact(buffer, length);
        ByteBuffer in = ByteBuffer.wrap(all).order(ByteOrder.LITTLE_ENDIAN);
        int count = in.getInt();
        List<byte[]> frames = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            byte[] frame = new byte[in.getInt()];
            in.get(frame);
            frames.add(frame);
        }
        return frames;
    }

    private static String lastError() throws Throwable {
        MemorySegment text = (MemorySegment) lastError.invokeExact();
        if (text.equals(MemorySegment.NULL)) {
            return "native 宿主没有给出错误信息";
        }
        return text.reinterpret(Long.MAX_VALUE).getString(0);
    }
}
