package dev.radionoise.mixin;

import dev.radionoise.ChunkFeed;
import dev.radionoise.ClientDigest;

import net.minecraft.client.multiplayer.ClientLevel;
import net.minecraft.core.BlockPos;
import net.minecraft.network.protocol.game.ClientboundLevelChunkPacketData;
import net.minecraft.world.level.Level;
import net.minecraft.world.level.block.state.BlockState;
import net.minecraft.world.level.chunk.LevelChunk;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfoReturnable;

/** 客户端区块的方块变化同步进摘要缓存。 */
@Mixin(LevelChunk.class)
public abstract class LevelChunkMixin {
    @Inject(
            method = "setBlockState(Lnet/minecraft/core/BlockPos;Lnet/minecraft/world/level/block/state/BlockState;I)Lnet/minecraft/world/level/block/state/BlockState;",
            at = @At("RETURN"))
    private void radionoise$noteBlockChange(
            BlockPos pos, BlockState state, int flags, CallbackInfoReturnable<BlockState> cir) {
        BlockState oldState = cir.getReturnValue();
        if (oldState == null) {
            return;
        }
        LevelChunk chunk = (LevelChunk) (Object) this;
        Level level = chunk.getLevel();
        if (level instanceof ClientLevel) {
            ClientDigest.noteChange(chunk, pos, oldState, state);
            ChunkFeed.markDirty(chunk.getPos());
        }
    }

    @Inject(
            method = "replaceWithPacketData(IILnet/minecraft/network/protocol/game/ClientboundLevelChunkPacketData;)V",
            at = @At("RETURN"))
    private void radionoise$invalidateDigest(
            int chunkX, int chunkZ, ClientboundLevelChunkPacketData packetData, CallbackInfo ci) {
        LevelChunk chunk = (LevelChunk) (Object) this;
        if (chunk.getLevel() instanceof ClientLevel) {
            ClientDigest.invalidate(chunk);
            ChunkFeed.markDirty(chunk.getPos());
        }
    }
}
