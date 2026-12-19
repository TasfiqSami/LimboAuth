/*
 * Copyright (C) 2021 - 2025 Elytrium
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package net.elytrium.limboauth.command;

import com.google.common.collect.ImmutableList;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.command.SimpleCommand;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;
import net.elytrium.limboauth.BuildConstants;
import net.elytrium.limboauth.Msg;
import net.elytrium.limboauth.LimboAuth;
import net.elytrium.limboauth.Settings;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.TextColor;
import net.kyori.adventure.text.format.TextDecoration;

public class LimboAuthCommand extends RatelimitedCommand {

  private static final TextColor BRAND = TextColor.color(0x8B5CF6);
  private static final TextColor TEXT = TextColor.color(0xE2E8F0);
  private static final TextColor MUTED = TextColor.color(0x94A3B8);
  private static final TextColor COMMAND = TextColor.color(0xF0ABFC);
  private static final TextColor LINK = TextColor.color(0x2DD4BF);

  private static final List<Component> HELP_MESSAGE = List.of(
      Component.text("LimboAuth", BRAND, TextDecoration.BOLD)
          .append(Component.text(" " + BuildConstants.AUTH_VERSION, MUTED).decoration(TextDecoration.BOLD, false)),
      Component.text("Secure authorization for your network, built on LimboAPI.", TEXT),
      Component.text("Support: ", MUTED).append(Component.text("https://discord.syxlorpvp.club", LINK)),
      Component.empty()
  );

  private static final Component AVAILABLE_SUBCOMMANDS_MESSAGE = Component.text("Available subcommands", TEXT);
  private static final Component NO_AVAILABLE_SUBCOMMANDS_MESSAGE = Component.text("You do not have access to any subcommands.", MUTED);

  private final LimboAuth plugin;

  public LimboAuthCommand(LimboAuth plugin) {
    this.plugin = plugin;
  }

  @Override
  public List<String> suggest(SimpleCommand.Invocation invocation) {
    CommandSource source = invocation.source();
    String[] args = invocation.arguments();

    if (args.length == 0) {
      return Arrays.stream(Subcommand.values())
          .filter(command -> command.hasPermission(source))
          .map(Subcommand::getCommand)
          .collect(Collectors.toList());
    } else if (args.length == 1) {
      String argument = args[0];
      return Arrays.stream(Subcommand.values())
          .filter(command -> command.hasPermission(source))
          .map(Subcommand::getCommand)
          .filter(str -> str.regionMatches(true, 0, argument, 0, argument.length()))
          .collect(Collectors.toList());
    } else {
      return ImmutableList.of();
    }
  }

  @Override
  public void execute(CommandSource source, String[] args) {
    int argsAmount = args.length;
    if (argsAmount > 0) {
      try {
        Subcommand subcommand = Subcommand.valueOf(args[0].toUpperCase(Locale.ROOT));
        if (!subcommand.hasPermission(source)) {
          this.showHelp(source);
          return;
        }

        subcommand.executor.execute(this, source, args);
      } catch (IllegalArgumentException e) {
        this.showHelp(source);
      }
    } else {
      this.showHelp(source);
    }
  }

  @Override
  public boolean hasPermission(Invocation invocation) {
    return Settings.IMP.MAIN.COMMAND_PERMISSION_STATE.HELP
        .hasPermission(invocation.source(), "limboauth.commands.help");
  }

  private void showHelp(CommandSource source) {
    HELP_MESSAGE.forEach(line -> Msg.send(source, line));

    List<Subcommand> availableSubcommands = Arrays.stream(Subcommand.values())
        .filter(command -> command.hasPermission(source))
        .collect(Collectors.toList());

    if (availableSubcommands.size() > 0) {
      Msg.send(source, AVAILABLE_SUBCOMMANDS_MESSAGE);
      availableSubcommands.forEach(command -> Msg.send(source, command.getMessageLine()));
    } else {
      Msg.send(source, NO_AVAILABLE_SUBCOMMANDS_MESSAGE);
    }
  }

  private enum Subcommand {
    RELOAD("Reload the configuration.", Settings.IMP.MAIN.COMMAND_PERMISSION_STATE.RELOAD,
        (LimboAuthCommand parent, CommandSource source, String[] args) -> {
          parent.plugin.reload();
          Msg.send(source, LimboAuth.getSerializer().deserialize(Settings.IMP.MAIN.STRINGS.RELOAD));
        }),
    TESTMAIL("Send a test e-mail to check the SMTP settings.", Settings.IMP.MAIN.COMMAND_PERMISSION_STATE.TESTMAIL,
        (LimboAuthCommand parent, CommandSource source, String[] args) -> {
          Settings.MAIN.STRINGS strings = Settings.IMP.MAIN.STRINGS;
          if (!parent.plugin.getMailer().isEnabled()) {
            Msg.send(source, LimboAuth.getSerializer().deserialize(strings.TESTMAIL_DISABLED));
          } else if (args.length != 2 || !net.elytrium.limboauth.mail.Mailer.isValidAddress(args[1])) {
            Msg.send(source, LimboAuth.getSerializer().deserialize(strings.TESTMAIL_USAGE));
          } else {
            java.util.concurrent.CompletableFuture.runAsync(() -> {
              try {
                parent.plugin.getMailer().sendTest(args[1]);
                Msg.send(source, LimboAuth.getSerializer().deserialize(java.text.MessageFormat.format(strings.TESTMAIL_SENT, args[1])));
              } catch (Exception e) {
                String reason = String.valueOf(e.getMessage()).replace("{", "(").replace("}", ")");
                Msg.send(source, LimboAuth.getSerializer().deserialize(java.text.MessageFormat.format(strings.TESTMAIL_FAILED, reason.replace("<", "(").replace("'", ""))));
              }
            });
          }
        });

    private final String command;
    private final String description;
    private final CommandPermissionState permissionState;
    private final SubcommandExecutor executor;

    Subcommand(String description, CommandPermissionState permissionState, SubcommandExecutor executor) {
      this.permissionState = permissionState;
      this.command = this.name().toLowerCase(Locale.ROOT);
      this.description = description;
      this.executor = executor;
    }

    public boolean hasPermission(CommandSource source) {
      return this.permissionState.hasPermission(source, "limboauth.admin." + this.command);
    }

    public Component getMessageLine() {
      return Component.textOfChildren(
          Component.text("  /limboauth " + this.command, COMMAND),
          Component.text(" \u2013 ", MUTED),
          Component.text(this.description, TEXT)
      );
    }

    public String getCommand() {
      return this.command;
    }
  }

  private interface SubcommandExecutor {
    void execute(LimboAuthCommand parent, CommandSource source, String[] args);
  }
}
