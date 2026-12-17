package net.elytrium.limboauth;

import com.velocitypowered.api.network.ProtocolVersion;
import com.velocitypowered.api.proxy.Player;
import java.util.ArrayList;
import java.util.List;
import net.kyori.adventure.audience.Audience;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.ObjectComponent;
import net.kyori.adventure.text.TranslatableComponent;
import net.kyori.adventure.text.TranslationArgument;
import net.kyori.adventure.title.Title;

/**
 * Sends components to audiences and replaces sprite (object) components with a text symbol for clients that can not render them.
 */
public final class Msg {

  /** The first protocol version that can render sprite (object) components, Minecraft 1.21.9. */
  public static final ProtocolVersion SPRITE_VERSION = ProtocolVersion.MINECRAFT_1_21_9;
  private static final String FALLBACK_SYMBOL = "\u25C6";

  private Msg() {
  }

  public static boolean supportsSprites(ProtocolVersion version) {
    return version.compareTo(SPRITE_VERSION) >= 0;
  }

  /**
   * Replaces every sprite component with a small text symbol, keeping its style.
   */
  public static Component downgrade(Component component) {
    Component result = component;
    if (result instanceof ObjectComponent) {
      result = Component.text(FALLBACK_SYMBOL).style(result.style());
    } else if (result instanceof TranslatableComponent) {
      TranslatableComponent translatable = (TranslatableComponent) result;
      List<TranslationArgument> arguments = translatable.arguments();
      if (!arguments.isEmpty()) {
        List<Component> replaced = new ArrayList<>(arguments.size());
        for (TranslationArgument argument : arguments) {
          replaced.add(downgrade(argument.asComponent()));
        }
        result = translatable.arguments(replaced);
      }
    }

    List<Component> children = result.children();
    if (!children.isEmpty()) {
      List<Component> replaced = new ArrayList<>(children.size());
      for (Component child : children) {
        replaced.add(downgrade(child));
      }
      result = result.children(replaced);
    }

    return result;
  }

  public static Component forVersion(ProtocolVersion version, Component component) {
    return supportsSprites(version) ? component : downgrade(component);
  }

  public static Component forAudience(Audience audience, Component component) {
    if (audience instanceof Player) {
      return forVersion(((Player) audience).getProtocolVersion(), component);
    } else {
      return downgrade(component);
    }
  }

  public static void send(Audience audience, Component component) {
    audience.sendMessage(forAudience(audience, component));
  }

  public static void kick(Player player, Component component) {
    player.disconnect(forVersion(player.getProtocolVersion(), component));
  }

  public static void title(Player player, Title title) {
    ProtocolVersion version = player.getProtocolVersion();
    if (supportsSprites(version)) {
      player.showTitle(title);
    } else {
      player.showTitle(Title.title(downgrade(title.title()), downgrade(title.subtitle()), title.times()));
    }
  }
}
