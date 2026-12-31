package dev.radionoise;

import com.mojang.logging.LogUtils;
import net.neoforged.api.distmarker.Dist;
import net.neoforged.bus.api.IEventBus;
import net.neoforged.fml.common.Mod;
import net.neoforged.fml.loading.FMLEnvironment;
import net.neoforged.neoforge.network.event.RegisterPayloadHandlersEvent;
import net.neoforged.neoforge.network.handling.IPayloadContext;
import org.slf4j.Logger;

@Mod("radionoise")
public final class RadionoiseMod {

    public static final Logger LOGGER = LogUtils.getLogger();

    public RadionoiseMod(IEventBus modEventBus) {
        modEventBus.addListener(RegisterPayloadHandlersEvent.class, RadionoiseMod::registerPayloads);
        if (FMLEnvironment.getDist() == Dist.CLIENT) {
            RadionoiseClient.init();
        }
        LOGGER.info("[radionoise] common entrypoint loaded");
    }

    private static void registerPayloads(RegisterPayloadHandlersEvent event) {
        event.registrar("1")
                .optional()
                .playBidirectional(
                        RadionoisePayload.TYPE,
                        RadionoisePayload.STREAM_CODEC,
                        RadionoiseMod::handleServerPayload,
                        (payload, context) -> RadionoiseClient.handleClientPayload(payload));
        event.registrar("1")
                .optional()
                .playBidirectional(
                        RadionoiseCompressedPayload.TYPE,
                        RadionoiseCompressedPayload.STREAM_CODEC,
                        RadionoiseMod::handleCompressedServerPayload,
                        (payload, context) -> RadionoiseClient.handleCompressedPayload(payload));
    }

    private static void handleServerPayload(RadionoisePayload payload, IPayloadContext context) {
        // 权威在 Pumpkin 插件里；NeoForge 服务端不跑会话。
    }

    private static void handleCompressedServerPayload(
            RadionoiseCompressedPayload payload, IPayloadContext context) {
        // 权威在 Pumpkin 插件里；NeoForge 服务端不跑会话。
    }
}
