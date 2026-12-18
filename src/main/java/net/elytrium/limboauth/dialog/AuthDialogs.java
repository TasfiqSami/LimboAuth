package net.elytrium.limboauth.dialog;

import com.velocitypowered.api.network.ProtocolVersion;
import com.velocitypowered.proxy.protocol.packet.chat.ComponentHolder;
import net.elytrium.limboauth.Msg;
import net.kyori.adventure.nbt.BinaryTag;
import net.kyori.adventure.nbt.BinaryTagTypes;
import net.kyori.adventure.nbt.CompoundBinaryTag;
import net.kyori.adventure.nbt.ListBinaryTag;
import net.kyori.adventure.text.Component;
import org.checkerframework.checker.nullness.qual.Nullable;

/**
 * Builds the login, register and 2FA dialogs as {@code minecraft:multi_action} dialogs with text inputs.
 */
public final class AuthDialogs {

  public static final String SUBMIT_ID = "limboauth:submit";
  public static final String QUIT_ID = "limboauth:quit";
  public static final String FORGOT_ID = "limboauth:forgot";
  public static final String BACK_ID = "limboauth:back";
  public static final String RESEND_ID = "limboauth:resend";
  public static final String SKIP_ID = "limboauth:skip";
  public static final String PASSWORD_KEY = "password";
  public static final String REPEAT_KEY = "repeat";
  public static final String EMAIL_KEY = "email";
  public static final String CODE_KEY = "code";

  private AuthDialogs() {
  }

  /**
   * A dialog that is shown to the player.
   */
  public static final class Spec {

    public Component title;
    public Component body;
    @Nullable
    public Component error;
    public Component passwordLabel;
    public Component repeatLabel;
    public Component emailLabel;
    public Component codeLabel;
    public Component newPasswordLabel;
    public Component submitButton;
    public Component forgotButton;
    public Component backButton;
    public Component resendButton;
    public Component skipButton;
    public boolean skipAvailable;
    public Component quitButton;
    public Mode mode;
    public boolean repeat;
    public boolean forgotAvailable;
    public int maxPasswordLength = 71;
  }

  public enum Mode {
    REGISTER,
    LOGIN,
    TOTP,
    VERIFY,
    RESET_CODE,
    RESET_PASSWORD
  }

  public static CompoundBinaryTag build(ProtocolVersion version, Spec spec) {
    ListBinaryTag.Builder<CompoundBinaryTag> body = ListBinaryTag.builder(BinaryTagTypes.COMPOUND);
    if (spec.error != null) {
      body.add(plainMessage(version, spec.error, 300));
    }
    body.add(plainMessage(version, spec.body, 300));

    ListBinaryTag.Builder<CompoundBinaryTag> inputs = ListBinaryTag.builder(BinaryTagTypes.COMPOUND);
    ListBinaryTag.Builder<CompoundBinaryTag> actions = ListBinaryTag.builder(BinaryTagTypes.COMPOUND);
    actions.add(button(version, spec.submitButton, SUBMIT_ID));
    switch (spec.mode) {
      case REGISTER:
        inputs.add(textInput(version, PASSWORD_KEY, spec.passwordLabel, spec.maxPasswordLength));
        if (spec.repeat) {
          inputs.add(textInput(version, REPEAT_KEY, spec.repeatLabel, spec.maxPasswordLength));
        }
        inputs.add(textInput(version, EMAIL_KEY, spec.emailLabel, 254));
        break;
      case LOGIN:
        inputs.add(textInput(version, PASSWORD_KEY, spec.passwordLabel, spec.maxPasswordLength));
        if (spec.forgotAvailable) {
          actions.add(button(version, spec.forgotButton, FORGOT_ID));
        }
        break;
      case RESET_CODE:
        inputs.add(textInput(version, CODE_KEY, spec.codeLabel, 8));
        actions.add(button(version, spec.backButton, BACK_ID));
        break;
      case RESET_PASSWORD:
        inputs.add(textInput(version, PASSWORD_KEY, spec.newPasswordLabel, spec.maxPasswordLength));
        if (spec.repeat) {
          inputs.add(textInput(version, REPEAT_KEY, spec.repeatLabel, spec.maxPasswordLength));
        }
        actions.add(button(version, spec.backButton, BACK_ID));
        break;
      case VERIFY:
        inputs.add(textInput(version, CODE_KEY, spec.codeLabel, 8));
        actions.add(button(version, spec.resendButton, RESEND_ID));
        if (spec.skipAvailable) {
          actions.add(button(version, spec.skipButton, SKIP_ID));
        }
        break;
      case TOTP:
      default:
        inputs.add(textInput(version, CODE_KEY, spec.codeLabel, 8));
        break;
    }

    return CompoundBinaryTag.builder()
        .put("title", component(version, spec.title))
        .putBoolean("can_close_with_escape", false)
        .putString("after_action", "wait_for_response")
        .put("body", body.build())
        .put("inputs", inputs.build())
        .put("actions", actions.build())
        .put("exit_action", button(version, spec.quitButton, QUIT_ID))
        .putInt("columns", 1)
        .putString("type", "minecraft:multi_action")
        .build();
  }

  private static BinaryTag component(ProtocolVersion version, Component component) {
    return new ComponentHolder(version, Msg.forVersion(version, component)).getBinaryTag();
  }

  private static CompoundBinaryTag plainMessage(ProtocolVersion version, Component text, int width) {
    return CompoundBinaryTag.builder()
        .putString("type", "minecraft:plain_message")
        .put("contents", component(version, text))
        .putInt("width", width)
        .build();
  }

  private static CompoundBinaryTag textInput(ProtocolVersion version, String key, Component label, int maxLength) {
    return CompoundBinaryTag.builder()
        .putString("type", "minecraft:text")
        .putString("key", key)
        .put("label", component(version, label))
        .putInt("width", 250)
        .putInt("max_length", maxLength)
        .putString("initial", "")
        .build();
  }

  private static CompoundBinaryTag button(ProtocolVersion version, Component label, String id) {
    return CompoundBinaryTag.builder()
        .put("label", component(version, label))
        .putInt("width", 250)
        .put("action", CompoundBinaryTag.builder()
            .putString("type", "minecraft:dynamic/custom")
            .putString("id", id)
            .build())
        .build();
  }
}
