package net.elytrium.limboauth.dialog;

import com.velocitypowered.api.network.ProtocolVersion;
import com.velocitypowered.proxy.connection.MinecraftSessionHandler;
import com.velocitypowered.proxy.protocol.MinecraftPacket;
import com.velocitypowered.proxy.protocol.ProtocolUtils;
import io.netty.buffer.ByteBuf;
import net.kyori.adventure.nbt.CompoundBinaryTag;

/**
 * Clientbound "show dialog" packet of the PLAY state (Minecraft 1.21.6+), sent with an inline dialog definition.
 */
public class ShowDialogPacket implements MinecraftPacket {

  private final CompoundBinaryTag dialog;

  public ShowDialogPacket(CompoundBinaryTag dialog) {
    this.dialog = dialog;
  }

  public ShowDialogPacket() {
    throw new IllegalStateException();
  }

  @Override
  public void decode(ByteBuf buf, ProtocolUtils.Direction direction, ProtocolVersion protocolVersion) {
    throw new IllegalStateException();
  }

  @Override
  public void encode(ByteBuf buf, ProtocolUtils.Direction direction, ProtocolVersion protocolVersion) {
    // Holder: 0 means that the dialog is written inline (registry ids are written as id + 1).
    ProtocolUtils.writeVarInt(buf, 0);
    ProtocolUtils.writeBinaryTag(buf, protocolVersion, this.dialog);
  }

  @Override
  public boolean handle(MinecraftSessionHandler handler) {
    throw new IllegalStateException();
  }
}
