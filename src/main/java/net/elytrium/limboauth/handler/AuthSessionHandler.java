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

package net.elytrium.limboauth.handler;

import at.favre.lib.crypto.bcrypt.BCrypt;
import com.google.common.primitives.Longs;
import com.j256.ormlite.dao.Dao;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.proxy.protocol.packet.PluginMessagePacket;
import dev.samstevens.totp.code.CodeVerifier;
import dev.samstevens.totp.code.DefaultCodeGenerator;
import dev.samstevens.totp.code.DefaultCodeVerifier;
import dev.samstevens.totp.time.SystemTimeProvider;
import io.netty.buffer.ByteBuf;
import io.whitfin.siphash.SipHasher;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.text.MessageFormat;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import net.elytrium.commons.kyori.serialization.Serializer;
import net.elytrium.limboapi.api.Limbo;
import net.elytrium.limboapi.api.LimboSessionHandler;
import net.elytrium.limboapi.api.player.LimboPlayer;
import net.elytrium.limboauth.LimboAuth;
import net.elytrium.limboauth.Msg;
import net.elytrium.limboauth.Settings;
import net.elytrium.limboauth.dialog.AuthDialogs;
import net.elytrium.limboauth.dialog.ClearDialogPacket;
import net.elytrium.limboauth.dialog.CustomClickActionPacket;
import net.elytrium.limboauth.dialog.DialogProtocol;
import net.elytrium.limboauth.dialog.ShowDialogPacket;
import net.elytrium.limboauth.event.PostAuthorizationEvent;
import net.elytrium.limboauth.event.PostRegisterEvent;
import net.elytrium.limboauth.event.TaskEvent;
import net.elytrium.limboauth.migration.MigrationHash;
import net.elytrium.limboauth.mail.CodeChallenge;
import net.elytrium.limboauth.mail.Mailer;
import net.elytrium.limboauth.model.RegisteredPlayer;
import net.elytrium.limboauth.model.SQLRuntimeException;
import net.kyori.adventure.bossbar.BossBar;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.title.Title;
import org.checkerframework.checker.nullness.qual.Nullable;

public class AuthSessionHandler implements LimboSessionHandler {

  public static final CodeVerifier TOTP_CODE_VERIFIER = new DefaultCodeVerifier(new DefaultCodeGenerator(), new SystemTimeProvider());
  private static final BCrypt.Verifyer HASH_VERIFIER = BCrypt.verifyer();
  private static final BCrypt.Hasher HASHER = BCrypt.withDefaults();

  private static Component ratelimited;
  private static BossBar.Color bossbarColor;
  private static BossBar.Overlay bossbarOverlay;
  private static Component ipLimitKick;
  private static Component databaseErrorKick;
  private static String wrongNicknameCaseKick;
  private static Component timesUp;
  private static Component registerSuccessful;
  @Nullable
  private static Title registerSuccessfulTitle;
  private static Component[] loginWrongPassword;
  private static Component loginWrongPasswordKick;
  private static Component emailInvalid;
  private static Component forgotDisabled;
  private static Component forgotNoEmail;
  private static Component forgotFailed;
  private static Component forgotCooldown;
  private static Component resetUsage;
  private static Component resetWrongCode;
  private static Component resetNotRequested;
  private static Component resetSuccessful;
  private static Component resetCodeAccepted;
  private static Component verifyUsage;
  private static Component verifyNotPending;
  private static Component verifyFailed;
  private static Component verifyWrong;
  private static Component verifyExpired;
  private static Component verifySuccessful;
  private static Component verifyRequired;
  private static Component verifySkipped;
  @Nullable
  private static Title verifyTitle;
  private static Component totp;
  private static Component totpWrong;
  private static Component dialogQuitKick;
  @Nullable
  private static Title totpTitle;
  private static Component register;
  @Nullable
  private static Title registerTitle;
  private static Component[] login;
  @Nullable
  private static Title loginTitle;
  private static Component registerDifferentPasswords;
  private static Component registerPasswordTooLong;
  private static Component registerPasswordTooShort;
  private static Component registerPasswordUnsafe;
  private static Component loginSuccessful;
  private static Component sessionExpired;
  @Nullable
  private static Title loginSuccessfulTitle;
  @Nullable
  private static MigrationHash migrationHash;

  private final Dao<RegisteredPlayer, String> playerDao;
  private final Player proxyPlayer;
  private final LimboAuth plugin;

  private final long joinTime = System.currentTimeMillis();
  private final BossBar bossBar = BossBar.bossBar(
      Component.empty(),
      1.0F,
      bossbarColor,
      bossbarOverlay
  );
  private final boolean loginOnlyByMod = Settings.IMP.MAIN.MOD.ENABLED && Settings.IMP.MAIN.MOD.LOGIN_ONLY_BY_MOD;

  @Nullable
  private volatile RegisteredPlayer playerInfo;

  private ScheduledFuture<?> authMainTask;

  private LimboPlayer player;
  private int attempts = Settings.IMP.MAIN.LOGIN_ATTEMPTS;
  private volatile boolean totpState;
  private String tempPassword;
  private boolean tokenReceived;
  private volatile boolean dialogMode;
  private final CodeChallenge resetChallenge;
  private final CodeChallenge verifyChallenge;
  private volatile boolean resetPending;
  private volatile boolean resetVerified;
  private volatile boolean verifyState;
  private volatile long authDeadline = this.joinTime + Settings.IMP.MAIN.AUTH_TIME;
  @Nullable
  private Runnable afterVerify;
  private volatile boolean completed;
  @Nullable
  private volatile Component lastError;

  public AuthSessionHandler(Dao<RegisteredPlayer, String> playerDao, Player proxyPlayer, LimboAuth plugin, @Nullable RegisteredPlayer playerInfo) {
    this.playerDao = playerDao;
    this.proxyPlayer = proxyPlayer;
    this.plugin = plugin;
    this.playerInfo = playerInfo;
    this.resetChallenge = plugin.getChallenge("reset", proxyPlayer.getUsername());
    this.verifyChallenge = plugin.getChallenge("verify", proxyPlayer.getUsername());
  }

  @Override
  public void onSpawn(Limbo server, LimboPlayer player) {
    this.player = player;

    if (Settings.IMP.MAIN.DISABLE_FALLING) {
      this.player.disableFalling();
    } else {
      this.player.enableFalling();
    }

    Serializer serializer = LimboAuth.getSerializer();

    if (this.playerInfo == null) {
      try {
        if (this.isIpLimitReached()) {
          Msg.kick(this.proxyPlayer, ipLimitKick);
          return;
        }
      } catch (SQLException e) {
        Msg.kick(this.proxyPlayer, databaseErrorKick);
        throw new SQLRuntimeException(e);
      }
    } else {
      if (!this.proxyPlayer.getUsername().equals(this.playerInfo.getNickname())) {
        Msg.kick(this.proxyPlayer, serializer.deserialize(
            MessageFormat.format(wrongNicknameCaseKick, this.playerInfo.getNickname(), this.proxyPlayer.getUsername()))
        );
        return;
      }

      this.plugin.addAuthenticatingPlayer(player.getProxyPlayer().getUsername(), this);
    }

    boolean bossBarEnabled = !this.loginOnlyByMod && Settings.IMP.MAIN.ENABLE_BOSSBAR;
    int authTime = Settings.IMP.MAIN.AUTH_TIME;
    float multiplier = 1000.0F / authTime;
    this.authMainTask = this.player.getScheduledExecutor().scheduleWithFixedDelay(() -> {
      if (System.currentTimeMillis() > this.authDeadline) {
        Msg.kick(this.proxyPlayer, timesUp);
      } else {
        if (bossBarEnabled) {
          float secondsLeft = Math.max(0, this.authDeadline - System.currentTimeMillis()) / 1000.0F;
          this.bossBar.name(Msg.forVersion(this.proxyPlayer.getProtocolVersion(),
              serializer.deserialize(MessageFormat.format(Settings.IMP.MAIN.STRINGS.BOSSBAR, (int) secondsLeft))));
          // It's possible, that the progress value can overcome 1, e.g. 1.0000001.
          this.bossBar.progress(Math.min(1.0F, secondsLeft * multiplier));
        }
      }
    }, 0, 1, TimeUnit.SECONDS);

    if (bossBarEnabled) {
      this.proxyPlayer.showBossBar(this.bossBar);
    }

    if (!this.loginOnlyByMod) {
      this.sendMessage(true);

      if (Settings.IMP.MAIN.USE_DIALOGS && DialogProtocol.supports(this.proxyPlayer.getProtocolVersion())) {
        this.dialogMode = true;
        // The client needs a moment to finish joining before it can show a dialog.
        this.player.getScheduledExecutor().schedule(this::openDialog, Math.max(0, Settings.IMP.MAIN.DIALOG_OPEN_DELAY), TimeUnit.MILLISECONDS);
      }
    }
  }

  @Override
  public void onChat(String message) {
    if (this.loginOnlyByMod) {
      return;
    }

    if (!LimboAuth.RATELIMITER.attempt(this.proxyPlayer.getRemoteAddress().getAddress())) {
      Msg.send(this.proxyPlayer, AuthSessionHandler.ratelimited);
      return;
    }

    this.handleChat(message.trim().split("\\s+"));
    if (this.dialogMode && !this.completed) {
      // Keeps the dialog in sync with the state, if the player used the chat while a dialog is open.
      this.openDialog();
    }
  }

  private void handleChat(String[] args) {
    Command command = Command.parse(args[0]);
    boolean busy = this.totpState || this.verifyState;
    if (command == Command.REGISTER && !busy && this.playerInfo == null) {
      int base = Settings.IMP.MAIN.REGISTER_NEED_REPEAT_PASSWORD ? 3 : 2;
      if (args.length == base || args.length == base + 1) {
        this.processRegister(args[1], base == 3 ? args[2] : null, args.length > base ? args[base] : "");
        return;
      }
    } else if (command == Command.LOGIN && !busy && !this.resetPending && !this.resetVerified && this.playerInfo != null && args.length == 2) {
      this.processLogin(args[1]);
      return;
    } else if (command == Command.TOTP && this.totpState && this.playerInfo != null && args.length == 2) {
      if (this.processTotp(args[1])) {
        return;
      }
    } else if (command == Command.VERIFY && this.verifyState) {
      if (args.length == 2) {
        this.processVerify(args[1]);
      } else {
        this.error(verifyUsage);
      }
      return;
    } else if (command == Command.VERIFY && !this.verifyState) {
      this.error(verifyNotPending);
      return;
    } else if (command == Command.FORGOT && !busy && this.playerInfo != null && args.length == 1) {
      this.processForgot();
      return;
    } else if (command == Command.RESET && !busy && this.playerInfo != null) {
      if (args.length == 2) {
        if (this.resetVerified) {
          this.processResetPassword(args[1], null);
        } else {
          this.processResetCode(args[1]);
        }
      } else {
        this.error(resetUsage);
      }
      return;
    }

    this.sendMessage(false);
  }

  /**
   * Checks the alt account limit. Only cracked (password) accounts are counted, premium accounts are unlimited.
   * A limit of 0 or less disables the check.
   */
  private boolean isIpLimitReached() throws SQLException {
    int limit = Settings.IMP.MAIN.IP_LIMIT_REGISTRATIONS;
    if (limit <= 0) {
      return false;
    }

    String ip = this.proxyPlayer.getRemoteAddress().getAddress().getHostAddress();
    List<RegisteredPlayer> accounts = this.playerDao.queryForEq(RegisteredPlayer.IP_FIELD, ip);
    if (accounts == null) {
      return false;
    }

    long validTime = Settings.IMP.MAIN.IP_LIMIT_VALID_TIME;
    long now = System.currentTimeMillis();
    int count = 0;
    for (RegisteredPlayer account : accounts) {
      if (account.getHash().isEmpty() || !account.getPremiumUuid().isEmpty()) {
        continue;
      }

      if (validTime > 0 && account.getRegDate() < now - validTime) {
        account.setIP("");
        this.playerDao.update(account);
        continue;
      }

      ++count;
    }

    return count >= limit;
  }

  private void error(Component message) {
    this.lastError = message;
    Msg.send(this.proxyPlayer, message);
  }

  private void processRegister(String password, @Nullable String repeat, String email) {
    if (Settings.IMP.MAIN.REGISTER_NEED_REPEAT_PASSWORD && !password.equals(repeat)) {
      this.error(registerDifferentPasswords);
      return;
    }

    if (!this.checkPasswordLength(password) || !this.checkPasswordStrength(password)) {
      return;
    }

    email = email.trim();
    if (email.isEmpty() ? Settings.IMP.MAIN.REQUIRE_EMAIL : !Mailer.isValidAddress(email)) {
      this.error(emailInvalid);
      return;
    }

    try {
      // Checked again here, so several connections of one IP can not register at the same time to bypass the limit.
      if (this.isIpLimitReached()) {
        Msg.kick(this.proxyPlayer, ipLimitKick);
        return;
      }
    } catch (SQLException e) {
      Msg.kick(this.proxyPlayer, databaseErrorKick);
      throw new SQLRuntimeException(e);
    }

    this.saveTempPassword(password);
    RegisteredPlayer registeredPlayer = new RegisteredPlayer(this.proxyPlayer).setPassword(password).setEmail(email);

    try {
      this.playerDao.create(registeredPlayer);
      this.playerInfo = registeredPlayer;
    } catch (SQLException e) {
      Msg.kick(this.proxyPlayer, databaseErrorKick);
      throw new SQLRuntimeException(e);
    }

    Msg.send(this.proxyPlayer, registerSuccessful);
    if (registerSuccessfulTitle != null) {
      Msg.title(this.proxyPlayer, registerSuccessfulTitle);
    }

    if (this.needsVerification()) {
      this.afterVerify = this::completeRegister;
      this.startVerification();
    } else {
      this.completeRegister();
    }
  }

  private void completeRegister() {
    this.completed = true;
    this.clearDialog();
    this.plugin.getServer().getEventManager()
        .fire(new PostRegisterEvent(this::finishAuth, this.player, this.playerInfo, this.tempPassword))
        .thenAcceptAsync(this::finishAuth);
  }

  private void processLogin(String password) {
    this.saveTempPassword(password);

    if (password.length() > 0 && checkPassword(password, this.playerInfo, this.playerDao)) {
      if (this.playerInfo.getTotpToken().isEmpty()) {
        this.proceedLogin();
      } else {
        this.totpState = true;
        this.lastError = null;
        this.sendMessage(true);
      }
    } else if (--this.attempts != 0) {
      this.error(loginWrongPassword[this.attempts - 1]);
      this.checkBruteforceAttempts();
    } else {
      Msg.kick(this.proxyPlayer, loginWrongPasswordKick);
    }
  }

  /**
   * Returns true if the login is finished.
   */
  private boolean processTotp(String code) {
    if (TOTP_CODE_VERIFIER.isValidCode(this.playerInfo.getTotpToken(), code)) {
      this.totpState = false;
      this.proceedLogin();
      return true;
    } else {
      this.lastError = totpWrong;
      this.checkBruteforceAttempts();
      return false;
    }
  }

  private void extendAuthTime() {
    Settings.MAIN.EMAIL cfg = Settings.IMP.MAIN.EMAIL;
    long deadline = System.currentTimeMillis() + Math.max(Settings.IMP.MAIN.AUTH_TIME, cfg.CODE_MINUTES * 60_000L);
    if (deadline > this.authDeadline) {
      this.authDeadline = deadline;
    }
  }

  private void processForgot() {
    Settings.MAIN.EMAIL cfg = Settings.IMP.MAIN.EMAIL;
    Mailer mailer = this.plugin.getMailer();
    if (!mailer.isEnabled()) {
      this.error(forgotDisabled);
      return;
    }

    String email = this.playerInfo.getEmail();
    if (email.isEmpty()) {
      this.error(forgotNoEmail);
      return;
    }

    this.resetVerified = false;
    if (this.resetChallenge.isOnCooldown(cfg.RESEND_COOLDOWN_SECONDS)) {
      // The previous code is still valid, only show the code form again.
      this.resetPending = true;
      this.error(forgotCooldown);
      return;
    }

    this.extendAuthTime();
    String code = this.resetChallenge.issue(cfg.CODE_MINUTES);
    this.resetPending = true;
    String nickname = this.playerInfo.getNickname();
    this.sendCodeAsync(this.resetChallenge, () -> mailer.sendResetCode(email, nickname, code), Settings.IMP.MAIN.STRINGS.FORGOT_SENT,
        email, forgotFailed, () -> this.resetPending = false);
  }

  private void processResetCode(String code) {
    if (!this.resetPending) {
      this.error(resetNotRequested);
      return;
    }

    switch (this.resetChallenge.check(code)) {
      case OK:
        this.resetPending = false;
        this.resetVerified = true;
        this.lastError = null;
        Msg.send(this.proxyPlayer, resetCodeAccepted);
        break;
      case WRONG:
        this.error(resetWrongCode);
        this.checkBruteforceAttempts();
        break;
      default:
        this.resetPending = false;
        this.error(resetWrongCode);
        break;
    }
  }

  private void processResetPassword(String newPassword, @Nullable String repeat) {
    if (!this.resetVerified) {
      this.error(resetNotRequested);
      return;
    }

    if (repeat != null && Settings.IMP.MAIN.REGISTER_NEED_REPEAT_PASSWORD && !newPassword.equals(repeat)) {
      this.error(registerDifferentPasswords);
      return;
    }

    if (!this.checkPasswordLength(newPassword) || !this.checkPasswordStrength(newPassword)) {
      return;
    }

    try {
      this.playerInfo.setPassword(newPassword);
      // The code was delivered to this address, so it is verified now.
      this.playerInfo.setEmailVerified(true);
      this.playerDao.update(this.playerInfo);
    } catch (SQLException e) {
      Msg.kick(this.proxyPlayer, databaseErrorKick);
      throw new SQLRuntimeException(e);
    }

    this.plugin.removePlayerFromCacheLowercased(this.playerInfo.getLowercaseNickname());
    this.resetVerified = false;
    this.saveTempPassword(newPassword);
    Msg.send(this.proxyPlayer, resetSuccessful);
    if (this.playerInfo.getTotpToken().isEmpty()) {
      this.proceedLogin();
    } else {
      this.totpState = true;
      this.lastError = null;
      this.sendMessage(true);
    }
  }

  private interface MailTask {

    void run() throws Exception;
  }

  private void sendCodeAsync(CodeChallenge challenge, MailTask task, String sentMessage, String email, Component failedMessage,
      Runnable onFailure) {
    CompletableFuture.runAsync(() -> {
      try {
        task.run();
        Msg.send(this.proxyPlayer, LimboAuth.getSerializer().deserialize(MessageFormat.format(sentMessage, Mailer.mask(email))));
      } catch (Throwable t) {
        LimboAuth.getLogger().error("Unable to send an e-mail for {}", this.proxyPlayer.getUsername(), t);
        challenge.clear();
        onFailure.run();
        this.error(failedMessage);
        this.openDialog();
      }
    });
  }

  private boolean needsVerification() {
    Settings.MAIN.EMAIL cfg = Settings.IMP.MAIN.EMAIL;
    return cfg.ENABLED && cfg.VERIFICATION_ENABLED && this.playerInfo != null
        && !this.playerInfo.getEmail().isEmpty() && !this.playerInfo.isEmailVerified();
  }

  private void proceedLogin() {
    if (this.needsVerification()) {
      this.afterVerify = this::finishLogin;
      this.startVerification();
    } else {
      this.finishLogin();
    }
  }

  private void startVerification() {
    this.verifyState = true;
    this.lastError = null;
    this.extendAuthTime();
    String email = this.playerInfo.getEmail();
    Msg.send(this.proxyPlayer, LimboAuth.getSerializer().deserialize(
        MessageFormat.format(Settings.IMP.MAIN.STRINGS.VERIFY_PROMPT, Mailer.mask(email))));
    if (verifyTitle != null) {
      Msg.title(this.proxyPlayer, verifyTitle);
    }

    this.sendVerifyCode(false);
  }

  private void sendVerifyCode(boolean manual) {
    Settings.MAIN.EMAIL cfg = Settings.IMP.MAIN.EMAIL;
    if (this.verifyChallenge.isOnCooldown(cfg.RESEND_COOLDOWN_SECONDS)) {
      if (manual) {
        this.error(forgotCooldown);
      }
      return;
    }

    String email = this.playerInfo.getEmail();
    String nickname = this.playerInfo.getNickname();
    String code = this.verifyChallenge.issue(cfg.CODE_MINUTES);
    Mailer mailer = this.plugin.getMailer();
    this.sendCodeAsync(this.verifyChallenge, () -> mailer.sendVerifyCode(email, nickname, code), Settings.IMP.MAIN.STRINGS.VERIFY_SENT,
        email, verifyFailed, () -> { });
  }

  private void processVerify(String code) {
    switch (this.verifyChallenge.check(code)) {
      case OK:
        try {
          this.playerInfo.setEmailVerified(true);
          this.playerDao.update(this.playerInfo);
        } catch (SQLException e) {
          Msg.kick(this.proxyPlayer, databaseErrorKick);
          throw new SQLRuntimeException(e);
        }

        this.verifyState = false;
        Msg.send(this.proxyPlayer, verifySuccessful);
        this.runAfterVerify();
        break;
      case WRONG:
        this.error(verifyWrong);
        this.checkBruteforceAttempts();
        break;
      default:
        this.error(verifyExpired);
        break;
    }
  }

  private void skipVerification() {
    if (!this.verifyState) {
      return;
    }

    if (Settings.IMP.MAIN.EMAIL.VERIFICATION_REQUIRED) {
      this.error(verifyRequired);
      return;
    }

    this.verifyState = false;
    this.verifyChallenge.clear();
    Msg.send(this.proxyPlayer, verifySkipped);
    this.runAfterVerify();
  }

  private void runAfterVerify() {
    Runnable next = this.afterVerify;
    this.afterVerify = null;
    if (next != null) {
      next.run();
    }
  }

  private void openDialog() {
    if (this.completed || !this.dialogMode || !this.proxyPlayer.isActive()) {
      return;
    }

    try {
      AuthDialogs.Spec spec = new AuthDialogs.Spec();
      Settings.MAIN.STRINGS strings = Settings.IMP.MAIN.STRINGS;
      Serializer serializer = LimboAuth.getSerializer();
      spec.passwordLabel = serializer.deserialize(strings.DIALOG_PASSWORD_LABEL);
      spec.repeatLabel = serializer.deserialize(strings.DIALOG_REPEAT_PASSWORD_LABEL);
      spec.codeLabel = serializer.deserialize(strings.DIALOG_TOTP_LABEL);
      spec.emailLabel = serializer.deserialize(strings.DIALOG_EMAIL_LABEL);
      spec.forgotButton = serializer.deserialize(strings.DIALOG_FORGOT_BUTTON);
      spec.backButton = serializer.deserialize(strings.DIALOG_BACK_BUTTON);
      spec.newPasswordLabel = serializer.deserialize(strings.DIALOG_NEW_PASSWORD_LABEL);
      spec.repeat = Settings.IMP.MAIN.REGISTER_NEED_REPEAT_PASSWORD;
      spec.forgotAvailable = this.plugin.getMailer().isEnabled();
      spec.quitButton = serializer.deserialize(strings.DIALOG_QUIT_BUTTON);
      spec.resendButton = serializer.deserialize(strings.DIALOG_RESEND_BUTTON);
      spec.skipButton = serializer.deserialize(strings.DIALOG_SKIP_BUTTON);
      spec.maxPasswordLength = Math.min(71, Settings.IMP.MAIN.MAX_PASSWORD_LENGTH);
      if (this.lastError != null) {
        spec.error = serializer.deserialize(strings.DIALOG_ERROR_PREFIX).append(this.lastError);
        this.lastError = null;
      }

      if (this.totpState) {
        spec.mode = AuthDialogs.Mode.TOTP;
        spec.title = serializer.deserialize(strings.DIALOG_TOTP_TITLE);
        spec.body = serializer.deserialize(strings.DIALOG_TOTP_BODY);
        spec.submitButton = serializer.deserialize(strings.DIALOG_TOTP_BUTTON);
      } else if (this.verifyState) {
        spec.mode = AuthDialogs.Mode.VERIFY;
        spec.title = serializer.deserialize(strings.DIALOG_VERIFY_TITLE);
        spec.body = serializer.deserialize(MessageFormat.format(strings.DIALOG_VERIFY_BODY, Mailer.mask(this.playerInfo.getEmail())));
        spec.submitButton = serializer.deserialize(strings.DIALOG_VERIFY_BUTTON);
        spec.skipAvailable = !Settings.IMP.MAIN.EMAIL.VERIFICATION_REQUIRED;
      } else if (this.resetVerified) {
        spec.mode = AuthDialogs.Mode.RESET_PASSWORD;
        spec.title = serializer.deserialize(strings.DIALOG_RESET_PASSWORD_TITLE);
        spec.body = serializer.deserialize(strings.DIALOG_RESET_PASSWORD_BODY);
        spec.submitButton = serializer.deserialize(strings.DIALOG_RESET_PASSWORD_BUTTON);
      } else if (this.resetPending) {
        spec.mode = AuthDialogs.Mode.RESET_CODE;
        spec.title = serializer.deserialize(strings.DIALOG_RESET_TITLE);
        spec.body = serializer.deserialize(MessageFormat.format(strings.DIALOG_RESET_BODY, Mailer.mask(this.playerInfo.getEmail())));
        spec.submitButton = serializer.deserialize(strings.DIALOG_RESET_BUTTON);
      } else if (this.playerInfo == null) {
        spec.mode = AuthDialogs.Mode.REGISTER;
        spec.title = serializer.deserialize(strings.DIALOG_REGISTER_TITLE);
        spec.body = serializer.deserialize(strings.DIALOG_REGISTER_BODY);
        spec.submitButton = serializer.deserialize(strings.DIALOG_REGISTER_BUTTON);
      } else {
        spec.mode = AuthDialogs.Mode.LOGIN;
        spec.title = serializer.deserialize(strings.DIALOG_LOGIN_TITLE);
        spec.body = serializer.deserialize(MessageFormat.format(strings.DIALOG_LOGIN_BODY, this.attempts));
        spec.submitButton = serializer.deserialize(strings.DIALOG_LOGIN_BUTTON);
      }

      this.player.writePacketAndFlush(new ShowDialogPacket(AuthDialogs.build(this.proxyPlayer.getProtocolVersion(), spec)));
    } catch (Throwable t) {
      LimboAuth.getLogger().error("Unable to show the authorization dialog to {}, the chat commands still work.", this.proxyPlayer.getUsername(), t);
      this.dialogMode = false;
    }
  }

  private void clearDialog() {
    if (this.dialogMode && this.player != null) {
      this.player.writePacketAndFlush(new ClearDialogPacket());
    }
  }

  private void handleDialogClick(CustomClickActionPacket packet) {
    if (this.completed || !this.dialogMode) {
      return;
    }

    if (AuthDialogs.QUIT_ID.equals(packet.getId())) {
      Msg.kick(this.proxyPlayer, dialogQuitKick);
      return;
    }

    if (AuthDialogs.BACK_ID.equals(packet.getId())) {
      this.resetPending = false;
      this.resetVerified = false;
      this.resetChallenge.clear();
      this.openDialog();
      return;
    }

    if (AuthDialogs.SKIP_ID.equals(packet.getId())) {
      this.skipVerification();
      this.openDialog();
      return;
    }

    if (AuthDialogs.RESEND_ID.equals(packet.getId())) {
      if (this.verifyState) {
        this.sendVerifyCode(true);
      }
      this.openDialog();
      return;
    }

    if (AuthDialogs.FORGOT_ID.equals(packet.getId())) {
      if (this.playerInfo != null && !this.totpState && !this.verifyState) {
        this.processForgot();
      }
      this.openDialog();
      return;
    }

    if (!AuthDialogs.SUBMIT_ID.equals(packet.getId())) {
      return;
    }

    if (!LimboAuth.RATELIMITER.attempt(this.proxyPlayer.getRemoteAddress().getAddress())) {
      this.error(ratelimited);
    } else if (this.totpState) {
      this.processTotp(packet.getString(AuthDialogs.CODE_KEY).trim());
    } else if (this.verifyState) {
      this.processVerify(packet.getString(AuthDialogs.CODE_KEY));
    } else if (this.resetVerified && this.playerInfo != null) {
      this.processResetPassword(packet.getString(AuthDialogs.PASSWORD_KEY),
          Settings.IMP.MAIN.REGISTER_NEED_REPEAT_PASSWORD ? packet.getString(AuthDialogs.REPEAT_KEY) : null);
    } else if (this.resetPending && this.playerInfo != null) {
      this.processResetCode(packet.getString(AuthDialogs.CODE_KEY));
    } else if (this.playerInfo == null) {
      String password = packet.getString(AuthDialogs.PASSWORD_KEY);
      String repeat = Settings.IMP.MAIN.REGISTER_NEED_REPEAT_PASSWORD ? packet.getString(AuthDialogs.REPEAT_KEY) : null;
      if (password.isEmpty() || password.chars().anyMatch(Character::isWhitespace)) {
        this.error(registerPasswordTooShort);
      } else {
        this.processRegister(password, repeat, packet.getString(AuthDialogs.EMAIL_KEY));
      }
    } else {
      this.processLogin(packet.getString(AuthDialogs.PASSWORD_KEY));
    }

    // The dialog waits for a response from the server, so it has to be shown again (with the error, if any).
    this.openDialog();
  }

  @Override
  public void onGeneric(Object packet) {
    if (packet instanceof CustomClickActionPacket) {
      this.handleDialogClick((CustomClickActionPacket) packet);
      return;
    }

    if (Settings.IMP.MAIN.MOD.ENABLED && packet instanceof PluginMessagePacket) {
      PluginMessagePacket pluginMessage = (PluginMessagePacket) packet;
      String channel = pluginMessage.getChannel();

      if (channel.equals("MC|Brand") || channel.equals("minecraft:brand")) {
        // Minecraft can't handle the plugin message immediately after going to the PLAY
        // state, so we have to postpone sending it
        if (Settings.IMP.MAIN.MOD.ENABLED) {
          this.proxyPlayer.sendPluginMessage(this.plugin.getChannelIdentifier(this.proxyPlayer), new byte[0]);
        }
      } else if (channel.equals(this.plugin.getChannelIdentifier(this.proxyPlayer).getId())) {
        if (this.tokenReceived) {
          this.checkBruteforceAttempts();
          Msg.kick(this.proxyPlayer, Component.empty());
          return;
        }

        this.tokenReceived = true;

        if (this.playerInfo == null) {
          return;
        }

        ByteBuf data = pluginMessage.content();

        if (data.readableBytes() < 16) {
          this.checkBruteforceAttempts();
          Msg.send(this.proxyPlayer, sessionExpired);
          return;
        }

        long issueTime = data.readLong();
        long hash = data.readLong();

        if (this.playerInfo.getTokenIssuedAt() > issueTime) {
          Msg.send(this.proxyPlayer, sessionExpired);
          return;
        }

        byte[] lowercaseNicknameSerialized = this.playerInfo.getLowercaseNickname().getBytes(StandardCharsets.UTF_8);
        long correctHash = SipHasher.init(Settings.IMP.MAIN.MOD.VERIFY_KEY)
            .update(lowercaseNicknameSerialized)
            .update(Longs.toByteArray(issueTime))
            .digest();

        if (hash != correctHash) {
          this.checkBruteforceAttempts();
          Msg.send(this.proxyPlayer, sessionExpired);
          return;
        }

        this.finishAuth();
      }
    }
  }

  private void checkBruteforceAttempts() {
    this.plugin.incrementBruteforceAttempts(this.proxyPlayer.getRemoteAddress().getAddress());
    if (this.plugin.getBruteforceAttempts(this.proxyPlayer.getRemoteAddress().getAddress()) >= Settings.IMP.MAIN.BRUTEFORCE_MAX_ATTEMPTS) {
      Msg.kick(this.proxyPlayer, loginWrongPasswordKick);
    }
  }

  private void saveTempPassword(String password) {
    this.tempPassword = password;
  }

  @Override
  public void onDisconnect() {
    if (this.authMainTask != null) {
      this.authMainTask.cancel(true);
    }

    this.afterVerify = null;
    this.proxyPlayer.hideBossBar(this.bossBar);
    this.plugin.removeAuthenticatingPlayer(this.proxyPlayer.getUsername());
  }

  private void sendMessage(boolean sendTitle) {
    if (this.verifyState) {
      Msg.send(this.proxyPlayer, LimboAuth.getSerializer().deserialize(
          MessageFormat.format(Settings.IMP.MAIN.STRINGS.VERIFY_PROMPT, Mailer.mask(this.playerInfo.getEmail()))));
    } else if (this.totpState) {
      Msg.send(this.proxyPlayer, totp);
      if (sendTitle && totpTitle != null) {
        Msg.title(this.proxyPlayer, totpTitle);
      }
    } else if (this.playerInfo == null) {
      Msg.send(this.proxyPlayer, register);
      if (sendTitle && registerTitle != null) {
        Msg.title(this.proxyPlayer, registerTitle);
      }
    } else {
      Msg.send(this.proxyPlayer, login[this.attempts - 1]);
      if (sendTitle && loginTitle != null) {
        Msg.title(this.proxyPlayer, loginTitle);
      }
    }
  }

  private boolean checkPasswordLength(String password) {
    // BCrypt works with bytes, so non-ASCII characters count more than once.
    int length = password.getBytes(StandardCharsets.UTF_8).length;
    if (length > Math.min(71, Settings.IMP.MAIN.MAX_PASSWORD_LENGTH)) {
      this.error(registerPasswordTooLong);
      return false;
    } else if (password.length() < Settings.IMP.MAIN.MIN_PASSWORD_LENGTH) {
      this.error(registerPasswordTooShort);
      return false;
    } else {
      return true;
    }
  }

  private boolean checkPasswordStrength(String password) {
    if (password.chars().anyMatch(Character::isWhitespace)) {
      this.error(registerPasswordUnsafe);
      return false;
    }

    if (Settings.IMP.MAIN.CHECK_PASSWORD_STRENGTH && this.plugin.getUnsafePasswords().contains(password)) {
      this.error(registerPasswordUnsafe);
      return false;
    } else {
      return true;
    }
  }

  public void finishLogin() {
    this.completed = true;
    this.clearDialog();
    Msg.send(this.proxyPlayer, loginSuccessful);
    if (loginSuccessfulTitle != null) {
      Msg.title(this.proxyPlayer, loginSuccessfulTitle);
    }

    this.plugin.clearBruteforceAttempts(this.proxyPlayer.getRemoteAddress().getAddress());

    this.plugin.getServer().getEventManager()
        .fire(new PostAuthorizationEvent(this::finishAuth, this.player, this.playerInfo, this.tempPassword))
        .thenAcceptAsync(this::finishAuth);
  }

  private void finishAuth(TaskEvent event) {
    if (event.getResult() == TaskEvent.Result.CANCEL) {
      Msg.kick(this.proxyPlayer, event.getReason());
      return;
    } else if (event.getResult() == TaskEvent.Result.WAIT) {
      return;
    }

    this.finishAuth();
  }

  private void finishAuth() {
    if (Settings.IMP.MAIN.CRACKED_TITLE_SETTINGS.CLEAR_AFTER_LOGIN) {
      this.proxyPlayer.clearTitle();
    }

    try {
      this.plugin.updateLoginData(this.proxyPlayer);
    } catch (SQLException e) {
      throw new SQLRuntimeException(e);
    } catch (Throwable e) {
      e.printStackTrace();
    }

    this.plugin.cacheAuthUser(this.proxyPlayer);
    this.player.disconnect();
  }

  public static void reload() {
    Serializer serializer = LimboAuth.getSerializer();
    AuthSessionHandler.ratelimited = serializer.deserialize(Settings.IMP.MAIN.STRINGS.RATELIMITED);
    bossbarColor = Settings.IMP.MAIN.BOSSBAR_COLOR;
    bossbarOverlay = Settings.IMP.MAIN.BOSSBAR_OVERLAY;
    ipLimitKick = serializer.deserialize(Settings.IMP.MAIN.STRINGS.IP_LIMIT_KICK);
    databaseErrorKick = serializer.deserialize(Settings.IMP.MAIN.STRINGS.DATABASE_ERROR_KICK);
    wrongNicknameCaseKick = Settings.IMP.MAIN.STRINGS.WRONG_NICKNAME_CASE_KICK;
    timesUp = serializer.deserialize(Settings.IMP.MAIN.STRINGS.TIMES_UP);
    registerSuccessful = serializer.deserialize(Settings.IMP.MAIN.STRINGS.REGISTER_SUCCESSFUL);
    if (Settings.IMP.MAIN.STRINGS.REGISTER_SUCCESSFUL_TITLE.isEmpty() && Settings.IMP.MAIN.STRINGS.REGISTER_SUCCESSFUL_SUBTITLE.isEmpty()) {
      registerSuccessfulTitle = null;
    } else {
      registerSuccessfulTitle = Title.title(
          serializer.deserialize(Settings.IMP.MAIN.STRINGS.REGISTER_SUCCESSFUL_TITLE),
          serializer.deserialize(Settings.IMP.MAIN.STRINGS.REGISTER_SUCCESSFUL_SUBTITLE),
          Settings.IMP.MAIN.CRACKED_TITLE_SETTINGS.toTimes()
      );
    }
    int loginAttempts = Settings.IMP.MAIN.LOGIN_ATTEMPTS;
    loginWrongPassword = new Component[loginAttempts];
    for (int i = 0; i < loginAttempts; ++i) {
      loginWrongPassword[i] = serializer.deserialize(MessageFormat.format(Settings.IMP.MAIN.STRINGS.LOGIN_WRONG_PASSWORD, i + 1));
    }
    loginWrongPasswordKick = serializer.deserialize(Settings.IMP.MAIN.STRINGS.LOGIN_WRONG_PASSWORD_KICK);
    emailInvalid = serializer.deserialize(Settings.IMP.MAIN.STRINGS.EMAIL_INVALID);
    forgotDisabled = serializer.deserialize(Settings.IMP.MAIN.STRINGS.FORGOT_DISABLED);
    forgotNoEmail = serializer.deserialize(Settings.IMP.MAIN.STRINGS.FORGOT_NO_EMAIL);
    forgotFailed = serializer.deserialize(Settings.IMP.MAIN.STRINGS.FORGOT_FAILED);
    forgotCooldown = serializer.deserialize(Settings.IMP.MAIN.STRINGS.FORGOT_COOLDOWN);
    resetUsage = serializer.deserialize(Settings.IMP.MAIN.STRINGS.RESET_USAGE);
    resetWrongCode = serializer.deserialize(Settings.IMP.MAIN.STRINGS.RESET_WRONG_CODE);
    resetNotRequested = serializer.deserialize(Settings.IMP.MAIN.STRINGS.RESET_NOT_REQUESTED);
    resetSuccessful = serializer.deserialize(Settings.IMP.MAIN.STRINGS.RESET_SUCCESSFUL);
    resetCodeAccepted = serializer.deserialize(Settings.IMP.MAIN.STRINGS.RESET_CODE_ACCEPTED);
    verifyUsage = serializer.deserialize(Settings.IMP.MAIN.STRINGS.VERIFY_USAGE);
    verifyNotPending = serializer.deserialize(Settings.IMP.MAIN.STRINGS.VERIFY_NOT_PENDING);
    verifyFailed = serializer.deserialize(Settings.IMP.MAIN.STRINGS.VERIFY_FAILED);
    verifyWrong = serializer.deserialize(Settings.IMP.MAIN.STRINGS.VERIFY_WRONG);
    verifyExpired = serializer.deserialize(Settings.IMP.MAIN.STRINGS.VERIFY_EXPIRED);
    verifySuccessful = serializer.deserialize(Settings.IMP.MAIN.STRINGS.VERIFY_SUCCESSFUL);
    verifyRequired = serializer.deserialize(Settings.IMP.MAIN.STRINGS.VERIFY_REQUIRED);
    verifySkipped = serializer.deserialize(Settings.IMP.MAIN.STRINGS.VERIFY_SKIPPED);
    if (Settings.IMP.MAIN.STRINGS.VERIFY_TITLE.isEmpty() && Settings.IMP.MAIN.STRINGS.VERIFY_SUBTITLE.isEmpty()) {
      verifyTitle = null;
    } else {
      verifyTitle = Title.title(
          serializer.deserialize(Settings.IMP.MAIN.STRINGS.VERIFY_TITLE),
          serializer.deserialize(Settings.IMP.MAIN.STRINGS.VERIFY_SUBTITLE),
          Title.Times.times(java.time.Duration.ofMillis(500), java.time.Duration.ofSeconds(6), java.time.Duration.ofMillis(500))
      );
    }
    totp = serializer.deserialize(Settings.IMP.MAIN.STRINGS.TOTP);
    totpWrong = serializer.deserialize(Settings.IMP.MAIN.STRINGS.TOTP_WRONG);
    dialogQuitKick = serializer.deserialize(Settings.IMP.MAIN.STRINGS.DIALOG_QUIT_KICK);
    if (Settings.IMP.MAIN.STRINGS.TOTP_TITLE.isEmpty() && Settings.IMP.MAIN.STRINGS.TOTP_SUBTITLE.isEmpty()) {
      totpTitle = null;
    } else {
      totpTitle = Title.title(
          serializer.deserialize(Settings.IMP.MAIN.STRINGS.TOTP_TITLE),
          serializer.deserialize(Settings.IMP.MAIN.STRINGS.TOTP_SUBTITLE),
          Settings.IMP.MAIN.CRACKED_TITLE_SETTINGS.toTimes()
      );
    }
    register = serializer.deserialize(Settings.IMP.MAIN.STRINGS.REGISTER);
    if (Settings.IMP.MAIN.STRINGS.REGISTER_TITLE.isEmpty() && Settings.IMP.MAIN.STRINGS.REGISTER_SUBTITLE.isEmpty()) {
      registerTitle = null;
    } else {
      registerTitle = Title.title(
          serializer.deserialize(Settings.IMP.MAIN.STRINGS.REGISTER_TITLE),
          serializer.deserialize(Settings.IMP.MAIN.STRINGS.REGISTER_SUBTITLE),
          Settings.IMP.MAIN.CRACKED_TITLE_SETTINGS.toTimes()
      );
    }
    login = new Component[loginAttempts];
    for (int i = 0; i < loginAttempts; ++i) {
      login[i] = serializer.deserialize(MessageFormat.format(Settings.IMP.MAIN.STRINGS.LOGIN, i + 1));
    }
    if (Settings.IMP.MAIN.STRINGS.LOGIN_TITLE.isEmpty() && Settings.IMP.MAIN.STRINGS.LOGIN_SUBTITLE.isEmpty()) {
      loginTitle = null;
    } else {
      loginTitle = Title.title(
          serializer.deserialize(MessageFormat.format(Settings.IMP.MAIN.STRINGS.LOGIN_TITLE, loginAttempts)),
          serializer.deserialize(MessageFormat.format(Settings.IMP.MAIN.STRINGS.LOGIN_SUBTITLE, loginAttempts)),
          Settings.IMP.MAIN.CRACKED_TITLE_SETTINGS.toTimes()
      );
    }
    registerDifferentPasswords = serializer.deserialize(Settings.IMP.MAIN.STRINGS.REGISTER_DIFFERENT_PASSWORDS);
    registerPasswordTooLong = serializer.deserialize(Settings.IMP.MAIN.STRINGS.REGISTER_PASSWORD_TOO_LONG);
    registerPasswordTooShort = serializer.deserialize(Settings.IMP.MAIN.STRINGS.REGISTER_PASSWORD_TOO_SHORT);
    registerPasswordUnsafe = serializer.deserialize(Settings.IMP.MAIN.STRINGS.REGISTER_PASSWORD_UNSAFE);
    loginSuccessful = serializer.deserialize(Settings.IMP.MAIN.STRINGS.LOGIN_SUCCESSFUL);
    sessionExpired = serializer.deserialize(Settings.IMP.MAIN.STRINGS.MOD_SESSION_EXPIRED);
    if (Settings.IMP.MAIN.STRINGS.LOGIN_SUCCESSFUL_TITLE.isEmpty() && Settings.IMP.MAIN.STRINGS.LOGIN_SUCCESSFUL_SUBTITLE.isEmpty()) {
      loginSuccessfulTitle = null;
    } else {
      loginSuccessfulTitle = Title.title(
          serializer.deserialize(Settings.IMP.MAIN.STRINGS.LOGIN_SUCCESSFUL_TITLE),
          serializer.deserialize(Settings.IMP.MAIN.STRINGS.LOGIN_SUCCESSFUL_SUBTITLE),
          Settings.IMP.MAIN.CRACKED_TITLE_SETTINGS.toTimes()
      );
    }

    migrationHash = Settings.IMP.MAIN.MIGRATION_HASH;
  }

  public static boolean checkPassword(String password, RegisteredPlayer player, Dao<RegisteredPlayer, String> playerDao) {
    String hash = player.getHash();
    boolean isCorrect = HASH_VERIFIER.verify(
        password.getBytes(StandardCharsets.UTF_8),
        hash.replace("BCRYPT$", "$2a$").getBytes(StandardCharsets.UTF_8)
    ).verified;

    if (!isCorrect && migrationHash != null) {
      isCorrect = migrationHash.checkPassword(hash, password);
      if (isCorrect) {
        player.setPassword(password);
        try {
          playerDao.update(player);
        } catch (SQLException e) {
          throw new SQLRuntimeException(e);
        }
      }
    }

    return isCorrect;
  }

  public static RegisteredPlayer fetchInfo(Dao<RegisteredPlayer, String> playerDao, UUID uuid) {
    try {
      List<RegisteredPlayer> playerList = playerDao.queryForEq(RegisteredPlayer.PREMIUM_UUID_FIELD, uuid.toString());
      return (playerList != null ? playerList.size() : 0) == 0 ? null : playerList.get(0);
    } catch (SQLException e) {
      throw new SQLRuntimeException(e);
    }
  }

  public static RegisteredPlayer fetchInfo(Dao<RegisteredPlayer, String> playerDao, String nickname) {
    return AuthSessionHandler.fetchInfoLowercased(playerDao, nickname.toLowerCase(Locale.ROOT));
  }

  public static RegisteredPlayer fetchInfoLowercased(Dao<RegisteredPlayer, String> playerDao, String nickname) {
    try {
      List<RegisteredPlayer> playerList = playerDao.queryForEq(RegisteredPlayer.LOWERCASE_NICKNAME_FIELD, nickname);
      return (playerList != null ? playerList.size() : 0) == 0 ? null : playerList.get(0);
    } catch (SQLException e) {
      throw new SQLRuntimeException(e);
    }
  }

  /**
   * Use {@link RegisteredPlayer#genHash(String)} or {@link RegisteredPlayer#setPassword}
   */
  @Deprecated()
  public static String genHash(String password) {
    return HASHER.hashToString(Settings.IMP.MAIN.BCRYPT_COST, password.toCharArray());
  }


  private enum Command {

    INVALID,
    REGISTER,
    LOGIN,
    TOTP,
    FORGOT,
    RESET,
    VERIFY;

    static Command parse(String command) {
      if (Settings.IMP.MAIN.REGISTER_COMMAND.contains(command)) {
        return Command.REGISTER;
      } else if (Settings.IMP.MAIN.LOGIN_COMMAND.contains(command)) {
        return Command.LOGIN;
      } else if (Settings.IMP.MAIN.TOTP_COMMAND.contains(command)) {
        return Command.TOTP;
      } else if (Settings.IMP.MAIN.FORGOT_COMMAND.contains(command)) {
        return Command.FORGOT;
      } else if (Settings.IMP.MAIN.RESET_COMMAND.contains(command)) {
        return Command.RESET;
      } else if (Settings.IMP.MAIN.VERIFY_COMMAND.contains(command)) {
        return Command.VERIFY;
      } else {
        return Command.INVALID;
      }
    }
  }
}
