package net.elytrium.limboauth.dialog;

import com.velocitypowered.api.network.ProtocolVersion;
import com.velocitypowered.proxy.connection.MinecraftSessionHandler;
import com.velocitypowered.proxy.protocol.MinecraftPacket;
import com.velocitypowered.proxy.protocol.ProtocolUtils;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import net.kyori.adventure.nbt.BinaryTag;
import net.kyori.adventure.nbt.BinaryTagIO;
import net.kyori.adventure.nbt.CompoundBinaryTag;
import org.checkerframework.checker.nullness.qual.Nullable;

/**
 * Serverbound packet that is sent when a dialog button with the {@code minecraft:dynamic/custom} action is pressed.
 */
public class CustomClickActionPacket implements MinecraftPacket {

  private String id = "";
  @Nullable
  private CompoundBinaryTag payload;

  public String getId() {
    return this.id;
  }

  @Nullable
  public CompoundBinaryTag getPayload() {
    return this.payload;
  }

  /**
   * Returns a text input value of the payload.
   */
  public String getString(String key) {
    if (this.payload == null) {
      return "";
    }

    BinaryTag tag = this.payload.get(key);
    return tag == null ? "" : this.payload.getString(key, "");
  }

  @Override
  public void decode(ByteBuf buf, ProtocolUtils.Direction direction, ProtocolVersion protocolVersion) {
    this.id = ProtocolUtils.readString(buf, 32767);
    this.payload = null;

    // The payload is an optional, length prefixed NBT. The decoding is tolerant, because the exact layout
    // differs between the game versions; a malformed payload is treated as an empty one.
    ByteBuf rest = buf.readRetainedSlice(buf.readableBytes());
    try {
      this.payload = tryDecode(rest, protocolVersion);
    } catch (Throwable ignored) {
      this.payload = null;
    } finally {
      rest.release();
    }
  }

  @Nullable
  private static CompoundBinaryTag tryDecode(ByteBuf rest, ProtocolVersion version) {
    if (!rest.isReadable()) {
      return null;
    }

    // 1: [VarInt length][NBT]
    try {
      ByteBuf copy = rest.slice();
      int length = ProtocolUtils.readVarInt(copy);
      if (length > 0 && length <= copy.readableBytes()) {
        CompoundBinaryTag tag = readCompound(copy.readSlice(length), version);
        if (tag != null) {
          return tag;
        }
      }
    } catch (Throwable ignored) {
      // Try the next layout.
    }

    // 2: [boolean present][VarInt length][NBT]
    try {
      ByteBuf copy = rest.slice();
      if (copy.readBoolean()) {
        int length = ProtocolUtils.readVarInt(copy);
        if (length > 0 && length <= copy.readableBytes()) {
          CompoundBinaryTag tag = readCompound(copy.readSlice(length), version);
          if (tag != null) {
            return tag;
          }
        }
      }
    } catch (Throwable ignored) {
      // Try the next layout.
    }

    // 3: [boolean present][NBT]
    try {
      ByteBuf copy = rest.slice();
      if (copy.readBoolean()) {
        CompoundBinaryTag tag = readCompound(copy, version);
        if (tag != null) {
          return tag;
        }
      }
    } catch (Throwable ignored) {
      // Try the next layout.
    }

    // 4: [NBT]
    try {
      return readCompound(rest.slice(), version);
    } catch (Throwable ignored) {
      return null;
    }
  }

  @Nullable
  private static CompoundBinaryTag readCompound(ByteBuf buf, ProtocolVersion version) {
    BinaryTag tag = ProtocolUtils.readBinaryTag(Unpooled.wrappedBuffer(buf.nioBuffer()), version, BinaryTagIO.reader());
    return tag instanceof CompoundBinaryTag ? (CompoundBinaryTag) tag : null;
  }

  @Override
  public void encode(ByteBuf buf, ProtocolUtils.Direction direction, ProtocolVersion protocolVersion) {
    throw new IllegalStateException();
  }

  @Override
  public boolean handle(MinecraftSessionHandler handler) {
    // LimboAPI forwards packets without a dedicated callback to LimboSessionHandler#onGeneric.
    handler.handleGeneric(this);
    return true;
  }
}
