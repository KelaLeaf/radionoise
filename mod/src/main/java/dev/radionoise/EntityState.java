package dev.radionoise;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;

import net.minecraft.core.registries.BuiltInRegistries;
import net.minecraft.nbt.CompoundTag;
import net.minecraft.nbt.NbtIo;
import net.minecraft.resources.Identifier;
import net.minecraft.util.ProblemReporter;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.EntitySpawnReason;
import net.minecraft.world.entity.EntityType;
import net.minecraft.world.level.Level;
import net.minecraft.world.level.storage.TagValueInput;
import net.minecraft.world.level.storage.TagValueOutput;

/** 真实实体与交接状态字节之间的转换。 */
final class EntityState {
    private EntityState() {}

    static byte[] encode(Entity entity) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            TagValueOutput output = TagValueOutput.createWithContext(
                    ProblemReporter.DISCARDING, entity.registryAccess());
            entity.saveWithoutId(output);
            NbtIo.write(output.buildResult(), out);
        }
        return EntityFrame.wrap(
                BuiltInRegistries.ENTITY_TYPE.getKey(entity.getType()).toString(), bytes.toByteArray());
    }

    /** 按类型新建实体并载入状态字节里的 NBT。 */
    static Entity createEntity(EntityFrame.Frame frame, Level level) throws IOException {
        EntityType<?> type = BuiltInRegistries.ENTITY_TYPE.getValue(Identifier.parse(frame.type()));
        if (type == null) {
            throw new IllegalArgumentException("未知实体类型 " + frame.type());
        }
        Entity entity = type.create(level, EntitySpawnReason.LOAD);
        if (entity == null) {
            throw new IllegalArgumentException("实体类型不能在这个世界创建 " + frame.type());
        }
        CompoundTag tag = NbtIo.read(new DataInputStream(new ByteArrayInputStream(frame.nbt())));
        entity.load(TagValueInput.create(ProblemReporter.DISCARDING, level.registryAccess(), tag));
        return entity;
    }
}
