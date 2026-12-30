package dev.radionoise;

import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.Identifier;

/** C0 通道的一个载荷装着一条完整帧的字节。 */
public record RadionoisePayload(byte[] data) implements CustomPacketPayload {
    public static final Type<RadionoisePayload> TYPE =
            new Type<>(Identifier.fromNamespaceAndPath("radionoise", "c0"));

    public static final StreamCodec<FriendlyByteBuf, RadionoisePayload> STREAM_CODEC =
            StreamCodec.of(RadionoisePayload::write, RadionoisePayload::read);

    private static void write(FriendlyByteBuf buffer, RadionoisePayload payload) {
        buffer.writeBytes(payload.data);
    }

    private static RadionoisePayload read(FriendlyByteBuf buffer) {
        byte[] data = new byte[buffer.readableBytes()];
        buffer.readBytes(data);
        return new RadionoisePayload(data);
    }

    @Override
    public Type<? extends CustomPacketPayload> type() {
        return TYPE;
    }
}
