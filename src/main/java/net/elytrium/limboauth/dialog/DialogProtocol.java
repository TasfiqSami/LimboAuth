package net.elytrium.limboauth.dialog;

import com.velocitypowered.api.network.ProtocolVersion;
import net.elytrium.limboapi.api.Limbo;
import net.elytrium.limboapi.api.protocol.PacketDirection;
import net.elytrium.limboapi.api.protocol.packets.PacketMapping;

/**
 * Registers the dialog packets on a Limbo server. Velocity has no PLAY state dialog packets, so they are declared here.
 */
public final class DialogProtocol {

  /** The first protocol version that supports dialogs (Minecraft 1.21.6). */
  public static final ProtocolVersion MIN_VERSION = ProtocolVersion.MINECRAFT_1_21_6;

  private DialogProtocol() {
  }

  public static boolean supports(ProtocolVersion version) {
    return version.compareTo(MIN_VERSION) >= 0;
  }

  public static void register(Limbo limbo) {
    limbo.registerPacket(PacketDirection.CLIENTBOUND, ShowDialogPacket.class, ShowDialogPacket::new, new PacketMapping[] {
        new PacketMapping(0x85, ProtocolVersion.MINECRAFT_1_21_6, true),
        new PacketMapping(0x8A, ProtocolVersion.MINECRAFT_1_21_9, true),
        new PacketMapping(0x8C, ProtocolVersion.MINECRAFT_26_1, true),
        new PacketMapping(0x8F, ProtocolVersion.MINECRAFT_26_3, true),
        new PacketMapping(0x90, ProtocolVersion.MINECRAFT_26_4, true)
    });
    limbo.registerPacket(PacketDirection.CLIENTBOUND, ClearDialogPacket.class, ClearDialogPacket::new, new PacketMapping[] {
        new PacketMapping(0x84, ProtocolVersion.MINECRAFT_1_21_6, true),
        new PacketMapping(0x89, ProtocolVersion.MINECRAFT_1_21_9, true),
        new PacketMapping(0x8B, ProtocolVersion.MINECRAFT_26_1, true),
        new PacketMapping(0x8E, ProtocolVersion.MINECRAFT_26_3, true),
        new PacketMapping(0x8F, ProtocolVersion.MINECRAFT_26_4, true)
    });
    limbo.registerPacket(PacketDirection.SERVERBOUND, CustomClickActionPacket.class, CustomClickActionPacket::new, new PacketMapping[] {
        new PacketMapping(0x41, ProtocolVersion.MINECRAFT_1_21_6, false),
        new PacketMapping(0x44, ProtocolVersion.MINECRAFT_26_1, false),
        // Velocity moves the neighbouring serverbound packets (resource pack response) by one in 26.3.
        new PacketMapping(0x45, ProtocolVersion.MINECRAFT_26_3, false)
    });
  }
}
