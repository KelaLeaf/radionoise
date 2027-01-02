package dev.radionoise;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.multiplayer.ClientLevel;
import net.minecraft.core.BlockPos;
import net.minecraft.world.entity.item.ItemEntity;
import net.minecraft.world.item.ItemStack;
import net.minecraft.world.item.Items;
import net.minecraft.world.level.block.Block;
import net.minecraft.world.level.block.Blocks;
import net.minecraft.world.level.block.state.BlockState;
import net.minecraft.world.level.chunk.LevelChunk;
import net.minecraft.world.level.chunk.LevelChunkSection;
import net.minecraft.world.level.chunk.status.ChunkStatus;
import net.minecraft.network.chat.Component;
import net.minecraft.server.packs.repository.Pack;
import net.minecraft.server.packs.repository.PackRepository;
import net.neoforged.fml.ModList;
import net.neoforged.fml.loading.FMLPaths;
import net.neoforged.neoforge.client.event.ClientPlayerNetworkEvent;
import net.neoforged.neoforge.client.event.ClientTickEvent;
import net.neoforged.neoforge.client.event.RenderFrameEvent;
import net.neoforged.neoforge.client.event.ScreenEvent;
import net.neoforged.neoforge.client.network.ClientPacketDistributor;
import net.neoforged.neoforge.common.NeoForge;
import net.neoforged.neoforge.event.tick.EntityTickEvent;
import net.neoforged.neoforge.network.registration.ChannelAttributes;

/** 客户端会话：进服生成 HELLO，收帧交给原生核心，退出释放。 */
public final class RadionoiseClient {
    private static final int COMPRESS_CAPABILITY = 1 << 4;
    private static final int MIN_COMPRESS_BYTES = 32;
    /** 帧时间探针最多保留的采样数。 */
    private static final int FRAME_PROBE_MAX_SAMPLES = 100_000;
    /** 帧时间探针：世界加载后等这么久再开始采，采 window 毫秒。 */
    private static long frameProbeDelayMs;
    private static long frameProbeWindowMs;
    private static long frameProbeWorldSince;
    private static long frameProbeSampleStart;
    private static long frameProbeLast;
    private static boolean frameProbeSampling;
    private static boolean frameProbeDone;
    private static final ArrayList<Long> frameProbeSamples = new ArrayList<>();
    /** 单个 C1 候选的等待上限：TCP 建连 2 秒加握手 5 秒。 */
    private static final long C1_ATTEMPT_MS = 8_000;
    /** 拨号前失败后的间隔。 */
    private static final long C1_RETRY_MS = 1_000;
    /** 玩家 id 较大的一方等这么久再拨，给较小的一方留出先连的窗口。 */
    private static final long C1_SECONDARY_DELAY_MS = 3_000;
    private static NativePeer peer;
    private static int lastStatus = -1;
    private static final int[] received = new int[9];
    private static volatile boolean syncing;
    private static long fetchDone;
    private static long fetchTotal;
    private static boolean fetchKnown;
    private static boolean loggedBatch;
    private static PayloadCompression compression;
    private static boolean capsSeen;
    private static boolean canCompress;
    private static int lastRegionX;
    private static int lastRegionZ;
    private static boolean lastRegionSet;
    private static boolean snapshotProbeDone;
    private static boolean backfillProbeDone;
    private static int backfillProbeTicks;
    private static boolean entityProbeDone;
    private static int entityProbeTicks;
    private static BlockPos probePos;
    private static BlockState probeOriginal;
    private static boolean c1Started;
    private static int c1Status;
    private static int c1PeerCount = -1;
    private static long c1NextPoll;
    private static String c1LastError = "";
    private static String c1DialTarget = "";
    private static List<String> c1DialEndpoints = List.of();
    private static int c1DialIndex;
    private static long c1DialNext;

    private RadionoiseClient() {}

    public static void init() {
        if (Boolean.getBoolean("radionoise.frameProbe")) {
            frameProbeDelayMs = Long.getLong("radionoise.frameProbeDelayMs", 25_000L);
            frameProbeWindowMs = Long.getLong("radionoise.frameProbeWindowMs", 20_000L);
            NeoForge.EVENT_BUS.addListener(RenderFrameEvent.Pre.class, RadionoiseClient::onFrameProbe);
        }
        if (Boolean.getBoolean("radionoise.off")) {
            RadionoiseMod.LOGGER.info("[radionoise] disabled by radionoise.off");
            return;
        }
        NeoForge.EVENT_BUS.addListener(ClientPlayerNetworkEvent.LoggingIn.class, RadionoiseClient::onLogin);
        NeoForge.EVENT_BUS.addListener(ClientPlayerNetworkEvent.LoggingOut.class, RadionoiseClient::onLogout);
        NeoForge.EVENT_BUS.addListener(ClientTickEvent.Post.class, RadionoiseClient::onTick);
        NeoForge.EVENT_BUS.addListener(ScreenEvent.Render.Post.class, RadionoiseClient::onScreenRender);
        NeoForge.EVENT_BUS.addListener(EntityTickEvent.Pre.class, RadionoiseClient::onEntityTick);
    }

    /** 帧时间探针：世界加载后等 delay 毫秒，按帧采样 window 毫秒，最后打印 p50/p95/p99 与最大值。 */
    private static void onFrameProbe(RenderFrameEvent.Pre event) {
        if (frameProbeDone) {
            return;
        }
        var minecraft = Minecraft.getInstance();
        long now = System.nanoTime();
        if (minecraft.level == null || minecraft.player == null) {
            frameProbeWorldSince = 0;
            return;
        }
        if (frameProbeWorldSince == 0) {
            frameProbeWorldSince = now;
            return;
        }
        if (!frameProbeSampling) {
            if (now - frameProbeWorldSince < frameProbeDelayMs * 1_000_000L) {
                return;
            }
            frameProbeSampling = true;
            frameProbeSampleStart = now;
            frameProbeLast = now;
            frameProbeSamples.clear();
            return;
        }
        frameProbeSamples.add(now - frameProbeLast);
        frameProbeLast = now;
        if (now - frameProbeSampleStart >= frameProbeWindowMs * 1_000_000L
                || frameProbeSamples.size() >= FRAME_PROBE_MAX_SAMPLES) {
            finishFrameProbe(now);
        }
    }

    private static void finishFrameProbe(long now) {
        frameProbeDone = true;
        if (frameProbeSamples.isEmpty()) {
            return;
        }
        long[] values = new long[frameProbeSamples.size()];
        for (int i = 0; i < values.length; i++) {
            values[i] = frameProbeSamples.get(i);
        }
        java.util.Arrays.sort(values);
        double seconds = (now - frameProbeSampleStart) / 1e9;
        String label = System.getProperty("radionoise.label", "");
        RadionoiseMod.LOGGER.info(
                "[radionoise] frame probe{}: {} frames over {} s, avg {} FPS, p50 {} ms, p95 {} ms, p99 {} ms, max {} ms",
                label.isEmpty() ? "" : " (" + label + ")",
                values.length,
                String.format(Locale.ROOT, "%.2f", seconds),
                String.format(Locale.ROOT, "%.1f", values.length / seconds),
                String.format(Locale.ROOT, "%.2f", percentile(values, 50) / 1e6),
                String.format(Locale.ROOT, "%.2f", percentile(values, 95) / 1e6),
                String.format(Locale.ROOT, "%.2f", percentile(values, 99) / 1e6),
                String.format(Locale.ROOT, "%.2f", values[values.length - 1] / 1e6));
    }

    private static double percentile(long[] sorted, int percent) {
        int index = (int) Math.ceil(percent / 100.0 * sorted.length) - 1;
        index = Math.max(0, Math.min(sorted.length - 1, index));
        return sorted[index];
    }

    private static void onLogin(ClientPlayerNetworkEvent.LoggingIn event) {
        // 对面是原版协议的服务器（Pumpkin 插件），NeoForge 不会为它协商频道；把 C0 记进 ad-hoc 表。
        ChannelAttributes.getOrCreateAdHocChannels(event.getConnection()).add(RadionoisePayload.TYPE.id());
        ChannelAttributes.getOrCreateAdHocChannels(event.getConnection())
                .add(RadionoiseCompressedPayload.TYPE.id());
        String problem = NativePeer.load(nativeLibrary(), coreWasm());
        if (!problem.isEmpty()) {
            RadionoiseMod.LOGGER.warn("[radionoise] client core unavailable: {}", problem);
            return;
        }
        try {
            Arrays.fill(received, 0);
            ClientDigest.clear();
            ChunkFeed.clear();
            EntityAdapter.clear();
            lastRegionSet = false;
            snapshotProbeDone = false;
            backfillProbeDone = false;
            backfillProbeTicks = 0;
            entityProbeDone = false;
            entityProbeTicks = 0;
            c1Started = false;
            c1Status = 0;
            c1PeerCount = -1;
            c1NextPoll = 0;
            c1LastError = "";
            c1DialTarget = "";
            c1DialEndpoints = List.of();
            c1DialIndex = 0;
            c1DialNext = 0;
            syncing = false;
            fetchDone = 0;
            fetchTotal = 0;
            fetchKnown = false;
            loggedBatch = false;
            capsSeen = false;
            canCompress = false;
            compression = new PayloadCompression();
            var server = Minecraft.getInstance().getCurrentServer();
            peer = NativePeer.open(cacheDir(), server == null ? "" : server.ip);
            lastStatus = peer.status();
            send(peer.start());
        } catch (Throwable error) {
            RadionoiseMod.LOGGER.warn("[radionoise] failed to start client session", error);
            close();
        }
    }

    private static void onLogout(ClientPlayerNetworkEvent.LoggingOut event) {
        close();
    }

    private static void onTick(ClientTickEvent.Post event) {
        if (peer == null) {
            return;
        }
        try {
            var minecraft = Minecraft.getInstance();
            if (minecraft.player != null) {
                var chunk = minecraft.player.chunkPosition();
                peer.setFocus(chunk.x(), chunk.z());
                if (minecraft.level instanceof ClientLevel level) {
                    int regionX = Math.floorDiv(minecraft.player.getBlockX(), 128);
                    int regionZ = Math.floorDiv(minecraft.player.getBlockZ(), 128);
                    if (lastRegionSet && (lastRegionX != regionX || lastRegionZ != regionZ)) {
                        // 人已经不在旧区域，旧的摘要不再更新，清掉免得拿过期值上报。
                        peer.clearStateHash(lastRegionX, lastRegionZ);
                    }
                    lastRegionX = regionX;
                    lastRegionZ = regionZ;
                    lastRegionSet = true;
                    byte[] digest = ClientDigest.regionDigest(level, regionX, regionZ, 8);
                    if (digest == null) {
                        peer.clearStateHash(regionX, regionZ);
                    } else {
                        peer.setStateHash(regionX, regionZ, digest);
                        if (!snapshotProbeDone
                                && Boolean.getBoolean("radionoise.snapshotProbe")) {
                            snapshotProbeDone = true;
                            snapshotProbe(level, regionX, regionZ);
                        }
                    }
                    peer.setDigestCounts(regionX, regionZ,
                            ClientDigest.blocksChanged(regionX, regionZ), 0, 0, 0);
                    runBackfillProbe(level, minecraft.player.getBlockX(), minecraft.player.getBlockY(),
                            minecraft.player.getBlockZ(), regionX, regionZ, peer);
                    if (peer.status() == 5) {
                        send(ChunkFeed.tick(level, peer, regionX, regionZ));
                    }
                }
            }
            refreshCompression();
            send(peer.tick());
            if (minecraft.level instanceof ClientLevel level) {
                applyRollbacks(level, peer);
                EntityAdapter.tick(level, peer);
                EntityAdapter.adopt(level, peer);
                if (minecraft.player != null && lastRegionSet) {
                    runEntityProbe(level, minecraft.player.getBlockX(), minecraft.player.getBlockY(),
                            minecraft.player.getBlockZ(), lastRegionX, lastRegionZ, peer);
                }
            }
            long[] progress = peer.fetchProgress();
            fetchDone = progress[0];
            fetchTotal = progress[1];
            fetchKnown = progress[2] != 0;
            logStatus();
            serviceC1();
        } catch (Throwable error) {
            RadionoiseMod.LOGGER.warn("[radionoise] client tick failed", error);
            close();
        }
    }

    static void handleClientPayload(RadionoisePayload payload) {
        if (peer == null) {
            RadionoiseMod.LOGGER.warn("[radionoise] got a c0 payload without a session");
            return;
        }
        try {
            processPayload(payload.data());
        } catch (Throwable error) {
            RadionoiseMod.LOGGER.warn("[radionoise] client frame handling failed", error);
            close();
        }
    }

    static void handleCompressedPayload(RadionoiseCompressedPayload payload) {
        if (peer == null) {
            RadionoiseMod.LOGGER.warn("[radionoise] got a c0b payload without a session");
            return;
        }
        try {
            if (compression == null) {
                throw new IllegalStateException("compression stream is not open");
            }
            processPayload(compression.decompress(payload.data()));
        } catch (Throwable error) {
            RadionoiseMod.LOGGER.warn("[radionoise] compressed payload handling failed", error);
            close();
        }
    }

    private static void processPayload(byte[] data) throws Throwable {
        List<byte[]> frames = FrameBatch.split(data);
        if (frames.size() > 1 && !loggedBatch) {
            loggedBatch = true;
            RadionoiseMod.LOGGER.info("[radionoise] received {} frames in one payload", frames.size());
        }
        List<byte[]> replies = new ArrayList<>();
        for (byte[] frame : frames) {
            int type = (frame[4] & 0xff) | ((frame[5] & 0xff) << 8);
            if (type >= 1 && type <= 8) {
                received[type]++;
            }
            replies.addAll(peer.handle(frame));
        }
        refreshCompression();
        send(replies);
        logStatus();
    }

    private static void refreshCompression() {
        if (capsSeen || peer == null) {
            return;
        }
        try {
            int caps = peer.serverCaps();
            if (caps != 0) {
                capsSeen = true;
                canCompress = (caps & COMPRESS_CAPABILITY) != 0;
                if (canCompress) {
                    RadionoiseMod.LOGGER.info("[radionoise] payload compression enabled");
                }
            }
        } catch (Throwable error) {
            RadionoiseMod.LOGGER.warn("[radionoise] cannot read server capabilities", error);
        }
    }

    private static void send(List<byte[]> frames) {
        for (byte[] payload : FrameBatch.pack(frames)) {
            if (canCompress && compression != null && payload.length >= MIN_COMPRESS_BYTES) {
                ClientPacketDistributor.sendToServer(
                        new RadionoiseCompressedPayload(compression.compress(payload)));
            } else {
                ClientPacketDistributor.sendToServer(new RadionoisePayload(payload));
            }
        }
    }

    private static void logStatus() throws Throwable {
        int status = peer.status();
        if (status != lastStatus) {
            RadionoiseMod.LOGGER.info("[radionoise] client state {} -> {}", lastStatus, status);
            lastStatus = status;
            if (status == 5) {
                RadionoiseMod.LOGGER.info(
                        "[radionoise] client ready: hello_ack={}, manifest={}, blob_chunks={}, grants={}",
                        received[2], received[4], received[6], received[7]);
                installPacks();
            }
        }
    }

    /** Ready 后启动 C1 监听并上报地址；每秒按候选顺序拨号，断链后重试。 */
    private static void serviceC1() {
        try {
            if (peer == null || peer.status() != 5) {
                return;
            }
            if (!c1Started) {
                List<byte[]> announce = peer.c1Listen();
                send(announce);
                c1Started = true;
                List<String> endpoints = peer.c1Endpoints();
                RadionoiseMod.LOGGER.info("[radionoise] c1 listening: {}", String.join(", ", endpoints));
            }
            long now = System.currentTimeMillis();
            if (now < c1NextPoll) {
                return;
            }
            c1NextPoll = now + 1000;
            int status = peer.c1Status();
            if (status != c1Status) {
                RadionoiseMod.LOGGER.info("[radionoise] c1 status {} -> {}", c1Status, status);
                if ((status & 2) == 0) {
                    // 链路断了，从第一个候选重新拨。
                    c1DialTarget = "";
                    c1DialIndex = 0;
                    c1DialNext = 0;
                }
                c1Status = status;
            }
            String error = peer.c1Error();
            if (!error.isEmpty() && !error.equals(c1LastError)) {
                c1LastError = error;
                RadionoiseMod.LOGGER.warn("[radionoise] c1 link error: {}", error);
            }
            List<NativePeer.C1Peer> peers = peer.c1Peers();
            if (peers.size() != c1PeerCount) {
                c1PeerCount = peers.size();
                RadionoiseMod.LOGGER.info("[radionoise] c1 peers: {}", peers.size());
            }
            var minecraft = Minecraft.getInstance();
            if (minecraft.player == null) {
                return;
            }
            String mine = minecraft.player.getUUID().toString().replace("-", "");
            NativePeer.C1Peer target = c1Target(peers, mine);
            if (target == null) {
                peer.c1Target(null);
                c1DialTarget = "";
                return;
            }
            peer.c1Target(target.player());
            if ((status & 2) != 0) {
                c1DialTarget = "";
                return;
            }
            String targetId = HexFormat.of().formatHex(target.player());
            List<String> endpoints = c1Endpoints(target.endpoints());
            if (endpoints.isEmpty()) {
                return;
            }
            if (!targetId.equals(c1DialTarget) || !endpoints.equals(c1DialEndpoints)) {
                c1DialTarget = targetId;
                c1DialEndpoints = endpoints;
                c1DialIndex = 0;
                boolean primary = mine.compareTo(targetId) < 0;
                c1DialNext = now + (primary ? 0 : C1_SECONDARY_DELAY_MS);
                RadionoiseMod.LOGGER.info("[radionoise] c1 target {} ({} endpoints, {})",
                        targetId, endpoints.size(), primary ? "primary" : "secondary");
            }
            if (now < c1DialNext) {
                return;
            }
            String endpoint = c1DialEndpoints.get(c1DialIndex % c1DialEndpoints.size());
            if (peer.c1Connect(endpoint) == 1) {
                c1DialIndex++;
                RadionoiseMod.LOGGER.info("[radionoise] c1 trying {} at {}", targetId, endpoint);
                c1DialNext = now + C1_ATTEMPT_MS;
            } else {
                // 上一次尝试还在进行或链路刚建立；等一会儿再看。
                c1DialNext = now + C1_RETRY_MS;
            }
        } catch (Throwable error) {
            RadionoiseMod.LOGGER.warn("[radionoise] c1 tick failed", error);
        }
    }

    /** 单链路先连目录里玩家 id 最小的对等方；一对里较小的一方先拨，较大的延时后作为回退也拨。 */
    private static NativePeer.C1Peer c1Target(List<NativePeer.C1Peer> peers, String mine) {
        NativePeer.C1Peer best = null;
        String bestId = null;
        for (NativePeer.C1Peer candidate : peers) {
            String id = HexFormat.of().formatHex(candidate.player());
            if (id.equals(mine)) {
                continue;
            }
            if (bestId == null || id.compareTo(bestId) < 0) {
                best = candidate;
                bestId = id;
            }
        }
        return best;
    }

    /** 非回环候选先试，回环放最后。 */
    private static List<String> c1Endpoints(List<String> endpoints) {
        List<String> ordered = new ArrayList<>();
        for (String endpoint : endpoints) {
            if (!isLoopbackEndpoint(endpoint)) {
                ordered.add(endpoint);
            }
        }
        for (String endpoint : endpoints) {
            if (isLoopbackEndpoint(endpoint)) {
                ordered.add(endpoint);
            }
        }
        return ordered;
    }

    private static boolean isLoopbackEndpoint(String endpoint) {
        String host = endpoint;
        if (host.startsWith("[")) {
            int end = host.indexOf(']');
            host = end < 0 ? host : host.substring(1, end);
        } else {
            int colon = host.lastIndexOf(':');
            if (colon >= 0) {
                host = host.substring(0, colon);
            }
        }
        return host.equals("localhost") || host.equals("::1") || host.startsWith("127.");
    }

    private static void onScreenRender(ScreenEvent.Render.Post event) {
        if (peer == null) {
            return;
        }
        Component text = loadingText();
        if (text == null) {
            return;
        }
        Minecraft minecraft = Minecraft.getInstance();
        GuiGraphicsExtractor graphics = event.getGuiGraphics();
        graphics.centeredText(minecraft.font, text,
                event.getScreen().width / 2, event.getScreen().height / 2 + 30, -1);
    }

    private static Component loadingText() {
        int status = lastStatus;
        if (status >= 1 && status <= 3) {
            if (status == 3 && fetchKnown && fetchTotal > 0) {
                long percent = Math.min(100, fetchDone * 100 / fetchTotal);
                return Component.translatable("radionoise.loading.syncing_percent", percent + "%");
            }
            return Component.translatable("radionoise.loading.syncing");
        }
        if (status == 4) {
            return Component.translatable("radionoise.loading.deploying");
        }
        if (status == 5 && syncing) {
            return Component.translatable("radionoise.loading.syncing");
        }
        return null;
    }

    private static void installPacks() {
        NativePeer session = peer;
        if (session == null) {
            return;
        }
        syncing = true;
        try {
            List<byte[]> assets = session.assets();
            Minecraft minecraft = Minecraft.getInstance();
            PackRepository repository = minecraft.getResourcePackRepository();
            Path packDirectory = minecraft.getResourcePackDirectory();
            Files.createDirectories(packDirectory);
            List<String> wantedNames = new ArrayList<>();
            List<String> wantedIds = new ArrayList<>();
            boolean incomplete = false;
            for (byte[] id : assets) {
                if (id.length != 32) {
                    RadionoiseMod.LOGGER.warn("[radionoise] asset id has {} bytes", id.length);
                    incomplete = true;
                    continue;
                }
                String hex = HexFormat.of().formatHex(id);
                Path indexFile = cacheDir().resolve(hex);
                if (!Files.isRegularFile(indexFile)) {
                    RadionoiseMod.LOGGER.warn("[radionoise] cached pack index {} is missing", hex);
                    incomplete = true;
                    continue;
                }
                String name = "radionoise-" + hex.substring(0, 12);
                ResourcePackIndex.Result result =
                        ResourcePackIndex.materialize(indexFile, cacheDir(), packDirectory.resolve(name));
                if (result.changed() < 0) {
                    RadionoiseMod.LOGGER.warn("[radionoise] resource pack {} is incomplete: {}", name, result.error());
                    incomplete = true;
                    continue;
                }
                wantedNames.add(name);
                wantedIds.add("file/" + name);
                RadionoiseMod.LOGGER.info("[radionoise] {} resource pack {} ({} files updated)",
                        result.changed() > 0 ? "installed" : "reusing", name, result.changed());
            }
            if (incomplete) {
                RadionoiseMod.LOGGER.warn("[radionoise] keeping current resource packs; the server pack set is incomplete");
                syncing = false;
                reportAssets(session, false, "server pack set is incomplete");
                return;
            }
            try (var entries = Files.list(packDirectory)) {
                for (Path entry : entries.toList()) {
                    String name = entry.getFileName().toString();
                    if (name.startsWith("radionoise-") && !wantedNames.contains(name)) {
                        try {
                            ResourcePackIndex.deleteTree(entry);
                            RadionoiseMod.LOGGER.info("[radionoise] removed stale resource pack {}", name);
                        } catch (IOException error) {
                            RadionoiseMod.LOGGER.warn("[radionoise] cannot remove stale resource pack {}", name, error);
                        }
                    }
                }
            }
            repository.reload();
            List<String> before = selectedIds(repository);
            List<String> selected = new ArrayList<>(before);
            selected.removeIf(id -> id.startsWith("file/radionoise-") && !wantedIds.contains(id));
            for (String id : wantedIds) {
                if (!selected.contains(id)) {
                    // 26.4.1 的所选列表里靠后的资源包后应用并覆盖前面的。
                    selected.add(id);
                }
            }
            if (selected.equals(before)) {
                boolean missingFromOptions = wantedIds.stream()
                        .anyMatch(id -> !minecraft.options.resourcePacks.contains(id));
                if (missingFromOptions) {
                    minecraft.options.updateResourcePacks(repository);
                }
                RadionoiseMod.LOGGER.info("[radionoise] resource packs unchanged: {}", wantedIds);
                syncing = false;
                reportAssets(session, true, "");
                return;
            }
            List<String> missing = wantedIds.stream()
                    .filter(id -> !repository.isAvailable(id))
                    .toList();
            if (!missing.isEmpty()) {
                RadionoiseMod.LOGGER.warn("[radionoise] resource pack not discovered: {}", missing);
                selected.removeAll(missing);
            }
            repository.setSelected(selected);
            RadionoiseMod.LOGGER.info("[radionoise] resource packs selected: {}", selected);
            for (String id : wantedIds) {
                Pack pack = repository.getPack(id);
                if (pack != null && !pack.getCompatibility().isCompatible()) {
                    RadionoiseMod.LOGGER.warn("[radionoise] resource pack {} is incompatible", id);
                }
            }
            minecraft.options.updateResourcePacks(repository);
            minecraft.reloadResourcePacks().whenComplete((unused, error) -> {
                syncing = false;
                if (error != null) {
                    RadionoiseMod.LOGGER.warn("[radionoise] resource reload failed", error);
                    minecraft.execute(() -> reportAssets(
                            session, false, "resource reload failed: " + error.getMessage()));
                } else {
                    RadionoiseMod.LOGGER.info("[radionoise] resource packs loaded: {}", wantedIds);
                    minecraft.execute(() -> reportAssets(session, true, ""));
                }
            });
        } catch (Throwable error) {
            syncing = false;
            RadionoiseMod.LOGGER.warn("[radionoise] resource pack install failed", error);
            reportAssets(session, false, "resource pack install failed: " + error);
        }
    }

    private static void reportAssets(NativePeer session, boolean applied, String detail) {
        if (peer != session) {
            return;
        }
        try {
            send(session.reportAssets(applied, detail));
        } catch (Throwable error) {
            RadionoiseMod.LOGGER.warn("[radionoise] cannot report resource pack status", error);
        }
    }

    /** 交接期间冻结中的实体不 tick，等对端接管后再继续。 */
    private static void onEntityTick(EntityTickEvent.Pre event) {
        if (EntityAdapter.frozen(event.getEntity())) {
            event.setCanceled(true);
        }
    }

    /**
     * 开发探针：本机拥有当前区域、对端持有下一个区域且 C1 已连时，在边界内侧生成一个无重力掉落物，
     * 用 0.5 格每 tick 的速度推过边界，验证实体交接。只有设置了系统属性 radionoise.entityProbe 才跑。
     */
    private static void runEntityProbe(ClientLevel level, int playerX, int playerY, int playerZ,
            int regionX, int regionZ, NativePeer peer) throws Throwable {
        if (entityProbeDone || !Boolean.getBoolean("radionoise.entityProbe")) {
            return;
        }
        if (peer.status() != 5 || peer.localEpoch(regionX, regionZ) == null
                || (peer.c1Status() & 2) == 0) {
            entityProbeTicks = 0;
            return;
        }
        int targetX = regionX + 1;
        NativePeer.C1Peer target = null;
        for (NativePeer.C1Peer candidate : peer.c1Peers()) {
            for (NativePeer.Region region : candidate.regions()) {
                if (region.x() == targetX && region.z() == regionZ) {
                    target = candidate;
                }
            }
        }
        if (target == null) {
            entityProbeTicks = 0;
            return;
        }
        entityProbeTicks++;
        if (entityProbeTicks < 100) {
            return;
        }
        double x = targetX * 128.0 - 2.0;
        double z = playerZ + 0.5;
        // 固定在高空，避开地表方块对水平移动的阻挡。
        ItemEntity item = new ItemEntity(level, x, 250.0, z, new ItemStack(Items.STONE));
        item.setDeltaMovement(0.5, 0.0, 0.0);
        item.setNoGravity(true);
        item.setId(EntityAdapter.nextLocalEntityId());
        level.addEntity(item);
        EntityAdapter.own(item, regionX, regionZ);
        entityProbeDone = true;
        RadionoiseMod.LOGGER.info(
                "[radionoise] entity probe: spawned item {} at ({}, {}, {}) motion (0.5, 0, 0) in region ({}, {}), peer region ({}, {})",
                item.getUUID(), item.getX(), item.getY(), item.getZ(),
                regionX, regionZ, targetX, regionZ);
    }

    /**
     * 开发探针：接管区域后在客户端世界改一个方块，制造与权威的分歧，用来验证回填把它恢复。
     * 只有设置了系统属性 radionoise.backfillProbe 才跑。
     */
    private static void runBackfillProbe(ClientLevel level, int playerX, int playerY, int playerZ,
            int regionX, int regionZ, NativePeer peer) throws Throwable {
        if (backfillProbeDone || !Boolean.getBoolean("radionoise.backfillProbe")) {
            return;
        }
        if (peer.status() != 5 || peer.localEpoch(regionX, regionZ) == null) {
            backfillProbeTicks = 0;
            return;
        }
        backfillProbeTicks++;
        if (backfillProbeTicks < 200) {
            return;
        }
        BlockPos pos = new BlockPos(playerX + 2, playerY - 1, playerZ + 2);
        LevelChunk chunk = level.getChunkSource()
                .getChunk(pos.getX() >> 4, pos.getZ() >> 4, ChunkStatus.FULL, false);
        if (chunk == null) {
            backfillProbeTicks--;
            return;
        }
        backfillProbeDone = true;
        BlockState oldState = chunk.getBlockState(pos);
        Block probe = oldState.is(Blocks.GOLD_BLOCK) ? Blocks.DIAMOND_BLOCK : Blocks.GOLD_BLOCK;
        if (oldState.is(probe)) {
            probe = Blocks.STONE;
        }
        BlockState probeState = probe.defaultBlockState();
        chunk.setBlockState(pos, probeState, 0);
        probePos = pos;
        probeOriginal = oldState;
        RadionoiseMod.LOGGER.info(
                "[radionoise] backfill probe: client block at ({}, {}, {}) {} -> {}; server world unchanged",
                pos.getX(), pos.getY(), pos.getZ(), oldState.getBlock(), probeState.getBlock());
    }

    /** 核心按权威检查点回滚后，把检查点 tree 里的区块快照写回客户端世界。 */
    private static void applyRollbacks(ClientLevel level, NativePeer peer) throws Throwable {
        for (NativePeer.RollbackTarget target : peer.takeRollback()) {
            int chunks = 0;
            int changed = 0;
            int missing = 0;
            for (NativePeer.ChunkBlob entry : target.chunks()) {
                LevelChunk chunk = level.getChunkSource()
                        .getChunk(entry.chunkX(), entry.chunkZ(), ChunkStatus.FULL, false);
                if (chunk == null) {
                    missing++;
                    continue;
                }
                byte[] data;
                try {
                    data = Files.readAllBytes(
                            cacheDir().resolve(HexFormat.of().formatHex(entry.blob())));
                } catch (IOException error) {
                    RadionoiseMod.LOGGER.warn("[radionoise] rollback blob for chunk ({}, {}) is missing",
                            entry.chunkX(), entry.chunkZ());
                    missing++;
                    continue;
                }
                ChunkSnapshot.Decoded decoded;
                try {
                    decoded = ChunkSnapshot.decode(data);
                } catch (IllegalArgumentException error) {
                    RadionoiseMod.LOGGER.warn("[radionoise] rollback blob for chunk ({}, {}) is invalid: {}",
                            entry.chunkX(), entry.chunkZ(), error.getMessage());
                    continue;
                }
                if (decoded.chunkX() != entry.chunkX() || decoded.chunkZ() != entry.chunkZ()) {
                    continue;
                }
                LevelChunkSection[] sections = chunk.getSections();
                if (decoded.sections().length != sections.length) {
                    RadionoiseMod.LOGGER.warn("[radionoise] rollback snapshot for chunk ({}, {}) has {} sections, world has {}",
                            entry.chunkX(), entry.chunkZ(), decoded.sections().length, sections.length);
                    continue;
                }
                for (int s = 0; s < sections.length; s++) {
                    int[] states = decoded.sections()[s];
                    for (int i = 0; i < states.length; i++) {
                        BlockState wanted = Block.BLOCK_STATE_REGISTRY.byId(states[i]);
                        if (wanted == null) {
                            continue;
                        }
                        int x = i & 15;
                        int z = (i >> 4) & 15;
                        int y = (i >> 8) & 15;
                        BlockState before = sections[s].getBlockState(x, y, z);
                        if (before == wanted) {
                            continue;
                        }
                        BlockPos pos = new BlockPos(
                                entry.chunkX() * 16 + x,
                                decoded.minY() + s * 16 + y,
                                entry.chunkZ() * 16 + z);
                        if (changed < 8) {
                            RadionoiseMod.LOGGER.info(
                                    "[radionoise] backfill changed block at ({}, {}, {}): {} -> {}",
                                    pos.getX(), pos.getY(), pos.getZ(), before.getBlock(), wanted.getBlock());
                        }
                        chunk.setBlockState(pos, wanted, 0);
                        changed++;
                    }
                }
                chunks++;
            }
            RadionoiseMod.LOGGER.info(
                    "[radionoise] backfilled region ({}, {}) epoch {} tick {}: {} chunks, {} blocks set, {} chunks not loaded",
                    target.regionX(), target.regionZ(), target.epoch(), target.tick(), chunks, changed, missing);
            if (probePos != null) {
                BlockState now = level.getBlockState(probePos);
                RadionoiseMod.LOGGER.info(
                        "[radionoise] backfill probe: block at ({}, {}, {}) is now {} (original {}, restored={})",
                        probePos.getX(), probePos.getY(), probePos.getZ(), now.getBlock(),
                        probeOriginal == null ? "?" : probeOriginal.getBlock(),
                        probeOriginal != null && now == probeOriginal);
                probePos = null;
            }
        }
    }

    /** 开发探针：把当前区域的区块编成快照再解回来，只有设置了 radionoise.snapshotProbe 才跑。 */
    private static void snapshotProbe(ClientLevel level, int regionX, int regionZ) {
        long start = System.nanoTime();
        int chunks = 0;
        long total = 0;
        int largest = 0;
        for (int dx = 0; dx < 8; dx++) {
            for (int dz = 0; dz < 8; dz++) {
                LevelChunk chunk = level.getChunkSource()
                        .getChunk(regionX * 8 + dx, regionZ * 8 + dz, ChunkStatus.FULL, false);
                if (chunk == null) {
                    continue;
                }
                byte[] snapshot = ClientChunkSnapshots.encode(level, chunk);
                ChunkSnapshot.Decoded decoded = ChunkSnapshot.decode(snapshot);
                if (decoded.sections().length != chunk.getSections().length) {
                    RadionoiseMod.LOGGER.warn(
                            "[radionoise] snapshot probe section count mismatch at chunk ({}, {})",
                            chunk.getPos().x(),
                            chunk.getPos().z());
                }
                chunks++;
                total += snapshot.length;
                largest = Math.max(largest, snapshot.length);
            }
        }
        long elapsedMs = (System.nanoTime() - start) / 1_000_000L;
        RadionoiseMod.LOGGER.info(
                "[radionoise] snapshot probe: {} chunks, total {} bytes, largest {} bytes, {} ms",
                chunks,
                total,
                largest,
                elapsedMs);
    }

    private static void close() {
        ClientDigest.clear();
        ChunkFeed.clear();
        EntityAdapter.clear();
        lastRegionSet = false;
        snapshotProbeDone = false;
        backfillProbeDone = false;
        backfillProbeTicks = 0;
        entityProbeDone = false;
        entityProbeTicks = 0;
        probePos = null;
        probeOriginal = null;
        c1Started = false;
        c1Status = 0;
        c1PeerCount = -1;
        c1NextPoll = 0;
        c1LastError = "";
        c1DialTarget = "";
        c1DialEndpoints = List.of();
        c1DialIndex = 0;
        c1DialNext = 0;
        syncing = false;
        capsSeen = false;
        canCompress = false;
        if (compression != null) {
            compression.close();
            compression = null;
        }
        if (peer != null) {
            peer.close();
            peer = null;
        }
        lastStatus = -1;
    }

    private static List<String> selectedIds(PackRepository repository) {
        List<String> ids = new ArrayList<>();
        for (Pack pack : repository.getSelectedPacks()) {
            ids.add(pack.getId());
        }
        return ids;
    }

    private static Path nativeLibrary() {
        String property = System.getProperty("radionoise.native.path");
        if (property != null && !property.isBlank()) {
            return Path.of(property);
        }
        String name = System.mapLibraryName("radionoise_host_ffi");
        Path target = extractionRoot().resolve(name);
        return extract("radionoise/native/" + platformKey() + "/" + name, target);
    }

    private static Path cacheDir() {
        return FMLPaths.CONFIGDIR.get().resolve("radionoise").resolve("cache");
    }

    private static Path coreWasm() {
        String property = System.getProperty("radionoise.wasm.path");
        if (property != null && !property.isBlank()) {
            return Path.of(property);
        }
        Path target = extractionRoot().resolve("radionoise_core.wasm");
        return extract("radionoise/native/radionoise_core.wasm", target);
    }

    private static Path extract(String resource, Path target) {
        if (Files.isRegularFile(target)) {
            return target;
        }
        try (InputStream in = RadionoiseClient.class.getResourceAsStream("/" + resource)) {
            if (in == null) {
                RadionoiseMod.LOGGER.warn("[radionoise] mod jar has no resource {}", resource);
                return target;
            }
            Files.createDirectories(target.getParent());
            Path temp = target.resolveSibling(target.getFileName() + ".tmp");
            Files.copy(in, temp, StandardCopyOption.REPLACE_EXISTING);
            Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException error) {
            RadionoiseMod.LOGGER.warn("[radionoise] cannot extract {} to {}", resource, target, error);
        }
        return target;
    }

    private static Path extractionRoot() {
        String version = "0";
        try {
            var file = ModList.get().getModFileById("radionoise");
            if (file != null && !file.versionString().isBlank()) {
                version = file.versionString();
            }
        } catch (RuntimeException error) {
            RadionoiseMod.LOGGER.warn("[radionoise] cannot read mod version, using {}", version, error);
        }
        return FMLPaths.CONFIGDIR.get().resolve("radionoise").resolve(version);
    }

    private static String platformKey() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        String osKey = os.contains("win") ? "windows" : os.contains("mac") ? "macos" : "linux";
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        String archKey = (arch.equals("aarch64") || arch.equals("arm64")) ? "arm64" : "x86_64";
        return osKey + "-" + archKey;
    }
}
