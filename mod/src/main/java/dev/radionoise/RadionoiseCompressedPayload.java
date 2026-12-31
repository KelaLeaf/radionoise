package dev.radionoise;

import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.Identifier;

/** C0B 通道的一个载荷装着经持久 deflate 流压缩的一批完整帧。 */
public record RadionoiseCompressedPayload(byte[] data) implements CustomPacketPayload {
    public static final Type<RadionoiseCompressedPayload> TYPE =
            new Type<>(Identifier.fromNamespaceAndPath("radionoise", "c0b"));

    public static final StreamCodec<FriendlyByteBuf, RadionoiseCompressedPayload> STREAM_CODEC =
            StreamCodec.of(RadionoiseCompressedPayload::write, RadionoiseCompressedPayload::read);

    private static void write(FriendlyByteBuf buffer, RadionoiseCompressedPayload payload) {
        buffer.writeBytes(payload.data);
    }

    private static RadionoiseCompressedPayload read(FriendlyByteBuf buffer) {
        byte[] data = new byte[buffer.readableBytes()];
        buffer.readBytes(data);
        return new RadionoiseCompressedPayload(data);
    }

    @Override
    public Type<? extends CustomPacketPayload> type() {
        return TYPE;
    }
}
