package net.elytrium.limboauth.command;

import com.j256.ormlite.dao.Dao;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.proxy.Player;
import java.sql.SQLException;
import java.text.MessageFormat;
import net.elytrium.commons.kyori.serialization.Serializer;
import net.elytrium.limboauth.LimboAuth;
import net.elytrium.limboauth.Msg;
import net.elytrium.limboauth.Settings;
import net.elytrium.limboauth.handler.AuthSessionHandler;
import net.elytrium.limboauth.mail.Mailer;
import net.elytrium.limboauth.model.RegisteredPlayer;
import net.elytrium.limboauth.model.SQLRuntimeException;

/**
 * Lets a logged in player set or change the e-mail address that is used for the password recovery.
 */
public class EmailCommand extends RatelimitedCommand {

  private final Dao<RegisteredPlayer, String> playerDao;

  public EmailCommand(Dao<RegisteredPlayer, String> playerDao) {
    this.playerDao = playerDao;
  }

  @Override
  public void execute(CommandSource source, String[] args) {
    Serializer serializer = LimboAuth.getSerializer();
    Settings.MAIN.STRINGS strings = Settings.IMP.MAIN.STRINGS;
    if (!(source instanceof Player)) {
      Msg.send(source, serializer.deserialize(strings.NOT_PLAYER));
      return;
    }

    RegisteredPlayer player = AuthSessionHandler.fetchInfo(this.playerDao, ((Player) source).getUsername());
    if (player == null) {
      Msg.send(source, serializer.deserialize(strings.NOT_REGISTERED));
      return;
    }

    if (args.length != 1) {
      Msg.send(source, serializer.deserialize(strings.EMAIL_USAGE));
      return;
    }

    if (!Mailer.isValidAddress(args[0])) {
      Msg.send(source, serializer.deserialize(strings.EMAIL_INVALID));
      return;
    }

    try {
      player.setEmail(args[0]);
      this.playerDao.update(player);
    } catch (SQLException e) {
      Msg.send(source, serializer.deserialize(strings.ERROR_OCCURRED));
      throw new SQLRuntimeException(e);
    }

    Msg.send(source, serializer.deserialize(MessageFormat.format(strings.EMAIL_SET_SUCCESSFUL, Mailer.mask(args[0]))));
  }

  @Override
  public boolean hasPermission(SimpleCommand.Invocation invocation) {
    return Settings.IMP.MAIN.COMMAND_PERMISSION_STATE.EMAIL.hasPermission(invocation.source(), "limboauth.commands.email");
  }
}
