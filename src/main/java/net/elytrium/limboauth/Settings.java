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

package net.elytrium.limboauth;

import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.List;
import java.util.Random;
import java.util.concurrent.ThreadLocalRandom;
import net.elytrium.commons.config.ConfigSerializer;
import net.elytrium.commons.config.YamlConfig;
import net.elytrium.commons.kyori.serialization.Serializers;
import net.elytrium.limboapi.api.chunk.Dimension;
import net.elytrium.limboapi.api.file.BuiltInWorldFileType;
import net.elytrium.limboapi.api.player.GameMode;
import net.elytrium.limboauth.command.CommandPermissionState;
import net.elytrium.limboauth.dependencies.DatabaseLibrary;
import net.elytrium.limboauth.migration.MigrationHash;
import net.kyori.adventure.bossbar.BossBar;
import net.kyori.adventure.title.Title;
import net.kyori.adventure.util.Ticks;

public class Settings extends YamlConfig {

  @Ignore
  public static final Settings IMP = new Settings();

  @Final
  public String VERSION = BuildConstants.AUTH_VERSION;

  @Comment({
      "Available serializers:",
      "LEGACY_AMPERSAND - \"&c&lExample &c&9Text\".",
      "LEGACY_SECTION - \"§c§lExample §c§9Text\".",
      "MINIMESSAGE - \"<bold><red>Example</red> <blue>Text</blue></bold>\". (https://webui.adventure.kyori.net/)",
      "GSON - \"[{\"text\":\"Example\",\"bold\":true,\"color\":\"red\"},{\"text\":\" \",\"bold\":true},{\"text\":\"Text\",\"bold\":true,\"color\":\"blue\"}]\". (https://minecraft.tools/en/json_text.php/)",
      "GSON_COLOR_DOWNSAMPLING - Same as GSON, but uses downsampling."
  })
  public Serializers SERIALIZER = Serializers.MINIMESSAGE;
  public String PREFIX = "<sprite:items:item/iron_door> <#8B5CF6><b>LimboAuth</b></#8B5CF6> <#475569>›</#475569>";

  @Create
  public MAIN MAIN;

  @Comment("Don't use \\n, use {NL} for new line, and {PRFX} for prefix.")
  public static class MAIN {

    @Comment("Maximum time for player to authenticate in milliseconds. If the player stays on the auth limbo for longer than this time, then the player will be kicked.")
    public int AUTH_TIME = 60000;
    public boolean ENABLE_BOSSBAR = true;
    @Comment("Show a login/register dialog (GUI) to Minecraft 1.21.6+ clients. Older clients use the chat commands, which always keep working.")
    public boolean USE_DIALOGS = true;
    @Comment("Delay in milliseconds before the dialog opens after the player spawns.")
    public int DIALOG_OPEN_DELAY = 800;
    @Comment("Available colors: PINK, BLUE, RED, GREEN, YELLOW, PURPLE, WHITE")
    public BossBar.Color BOSSBAR_COLOR = BossBar.Color.PURPLE;
    @Comment("Available overlays: PROGRESS, NOTCHED_6, NOTCHED_10, NOTCHED_12, NOTCHED_20")
    public BossBar.Overlay BOSSBAR_OVERLAY = BossBar.Overlay.PROGRESS;
    public int MIN_PASSWORD_LENGTH = 4;
    @Comment("Max password length for the BCrypt hashing algorithm, which is used in this plugin, can't be higher than 71. You can set a lower value than 71.")
    public int MAX_PASSWORD_LENGTH = 71;
    public boolean CHECK_PASSWORD_STRENGTH = true;
    public String UNSAFE_PASSWORDS_FILE = "unsafe_passwords.txt";
    @Comment({
        "Players with premium nicknames should register/auth if this option is enabled",
        "Players with premium nicknames must login with a premium Minecraft account if this option is disabled",
    })
    public boolean ONLINE_MODE_NEED_AUTH = false;
    @Comment({
        "WARNING: its experimental feature, so disable only if you really know what you are doing",
        "When enabled, this option will keep default 'online-mode-need-auth' behavior",
        "When disabled, this option will disable premium authentication for unregistered players if they fail it once,",
        "allowing offline-mode players to use online-mode usernames",
        "Does nothing when enabled, but when disabled require 'save-premium-accounts: true', 'online-mode-need-auth: false' and 'purge_premium_cache_millis > 100000'"
    })
    public boolean ONLINE_MODE_NEED_AUTH_STRICT = true;
    @Comment("Needs floodgate plugin if disabled.")
    public boolean FLOODGATE_NEED_AUTH = true;
    @Comment("TOTALLY disables hybrid auth feature")
    public boolean FORCE_OFFLINE_MODE = false;
    @Comment("Forces all players to get offline uuid")
    public boolean FORCE_OFFLINE_UUID = false;
    @Comment("If enabled, the plugin will firstly check whether the player is premium through the local database, and secondly through Mojang API.")
    public boolean CHECK_PREMIUM_PRIORITY_INTERNAL = true;
    @Comment("Delay in milliseconds before sending auth-confirming titles and messages to the player. (login-premium-title, login-floodgate, etc.)")
    public int PREMIUM_AND_FLOODGATE_MESSAGES_DELAY = 1250;
    @Comment({
        "Forcibly set player's UUID to the value from the database",
        "If the player had the cracked account, and switched to the premium account, the cracked UUID will be used."
    })
    public boolean SAVE_UUID = true;
    @Comment({
        "Saves in the database the accounts of premium users whose login is via online-mode-need-auth: false",
        "Can be disabled to reduce the size of stored data in the database"
    })
    public boolean SAVE_PREMIUM_ACCOUNTS = true;
    @Comment("Ask players for an e-mail address while registering. It is used for the password recovery (forgot password).")
    public boolean REQUIRE_EMAIL = true;
    public boolean ENABLE_TOTP = true;
    public boolean TOTP_NEED_PASSWORD = true;
    public boolean REGISTER_NEED_REPEAT_PASSWORD = true;
    public boolean CHANGE_PASSWORD_NEED_OLD_PASSWORD = true;
    @Comment("Used in unregister and premium commands.")
    public String CONFIRM_KEYWORD = "confirm";
    @Comment("This prefix will be added to offline mode players nickname")
    public String OFFLINE_MODE_PREFIX = "";
    @Comment("This prefix will be added to online mode players nickname")
    public String ONLINE_MODE_PREFIX = "";
    @Comment({
        "If you want to migrate your database from another plugin, which is not using BCrypt.",
        "You can set an old hash algorithm to migrate from.",
        "AUTHME - AuthMe SHA256(SHA256(password) + salt) that looks like $SHA$salt$hash (AuthMe, MoonVKAuth, DSKAuth, DBA)",
        "AUTHME_NP - AuthMe SHA256(SHA256(password) + salt) that looks like SHA$salt$hash (JPremium)",
        "SHA256_NP - SHA256(password) that looks like SHA$salt$hash",
        "SHA256_P - SHA256(password) that looks like $SHA$salt$hash",
        "SHA512_NP - SHA512(password) that looks like SHA$salt$hash",
        "SHA512_P - SHA512(password) that looks like $SHA$salt$hash",
        "SHA512_DBA - DBA plugin SHA512(SHA512(password) + salt) that looks like SHA$salt$hash (DBA, JPremium)",
        "MD5 - Basic md5 hash",
        "ARGON2 - Argon2 hash that looks like $argon2i$v=1234$m=1234,t=1234,p=1234$hash",
        "MOON_SHA256 - Moon SHA256(SHA256(password)) that looks like $SHA$hash (no salt)",
        "SHA256_NO_SALT - SHA256(password) that looks like $SHA$hash (NexAuth)",
        "SHA512_NO_SALT - SHA512(password) that looks like $SHA$hash (NexAuth)",
        "SHA512_P_REVERSED_HASH - SHA512(password) that looks like $SHA$hash$salt (nLogin)",
        "SHA512_NLOGIN - SHA512(SHA512(password) + salt) that looks like $SHA$hash$salt (nLogin)",
        "CRC32C - Basic CRC32C hash",
        "PLAINTEXT - Plain text",
    })
    public MigrationHash MIGRATION_HASH = MigrationHash.AUTHME;
    @Comment("Available dimensions: OVERWORLD, NETHER, THE_END")
    public Dimension DIMENSION = Dimension.THE_END;
    public long PURGE_CACHE_MILLIS = 3600000;
    public long PURGE_PREMIUM_CACHE_MILLIS = 28800000;
    public long PURGE_BRUTEFORCE_CACHE_MILLIS = 28800000;
    @Comment("Used to ban IPs when a possible attacker incorrectly enters the password")
    public int BRUTEFORCE_MAX_ATTEMPTS = 10;
    @Comment("QR Generator URL, set {data} placeholder")
    public String QR_GENERATOR_URL = "https://api.qrserver.com/v1/create-qr-code/?data={data}&size=200x200&ecc=M&margin=30";
    public String TOTP_ISSUER = "LimboAuth by Elytrium";
    public int BCRYPT_COST = 10;
    public int LOGIN_ATTEMPTS = 3;
    @Comment({
        "Alt account limiter: maximum cracked (password) accounts per IP address, set to 0 to disable.",
        "Premium accounts are not counted and are unlimited."
    })
    public int IP_LIMIT_REGISTRATIONS = 3;
    public int TOTP_RECOVERY_CODES_AMOUNT = 16;
    @Comment("Time in milliseconds, when ip limit works, set to 0 for disable.")
    public long IP_LIMIT_VALID_TIME = 21600000;
    @Comment({
        "Regex of allowed nicknames",
        "^ means the start of the line, $ means the end of the line",
        "[A-Za-z0-9_] is a character set of A-Z, a-z, 0-9 and _",
        "{3,16} means that allowed length is from 3 to 16 chars"
    })
    public String ALLOWED_NICKNAME_REGEX = "^[A-Za-z0-9_]{3,16}$";

    public boolean LOAD_WORLD = false;
    @Comment({
        "World file type:",
        " SCHEMATIC (MCEdit .schematic, 1.12.2 and lower, not recommended)",
        " STRUCTURE (structure block .nbt, any Minecraft version is supported, but the latest one is recommended).",
        " WORLDEDIT_SCHEM (WorldEdit .schem, any Minecraft version is supported, but the latest one is recommended)."
    })
    public BuiltInWorldFileType WORLD_FILE_TYPE = BuiltInWorldFileType.STRUCTURE;
    public String WORLD_FILE_PATH = "world.nbt";
    public boolean DISABLE_FALLING = true;

    @Comment("World time in ticks (24000 ticks == 1 in-game day)")
    public long WORLD_TICKS = 1000L;

    @Comment("World light level (from 0 to 15)")
    public int WORLD_LIGHT_LEVEL = 15;

    @Comment("Available: ADVENTURE, CREATIVE, SURVIVAL, SPECTATOR")
    public GameMode GAME_MODE = GameMode.ADVENTURE;

    @Comment({
        "Custom isPremium URL",
        "You can use Mojang one's API (set by default)",
        "Or CloudFlare one's: https://api.ashcon.app/mojang/v2/user/%s",
        "Or use this code to make your own API: https://blog.cloudflare.com/minecraft-api-with-workers-coffeescript/",
        "Or implement your own API, it should just respond with HTTP code 200 (see parameters below) only if the player is premium"
    })
    public String ISPREMIUM_AUTH_URL = "https://api.mojang.com/users/profiles/minecraft/%s";

    @Comment({
        "Status codes (see the comment above)",
        "Responses with unlisted status codes will be identified as responses with a server error",
        "Set 200 if you use using Mojang or CloudFlare API"
    })
    public List<Integer> STATUS_CODE_USER_EXISTS = List.of(200);
    @Comment("Set 204 and 404 if you use Mojang API, 404 if you use CloudFlare API")
    public List<Integer> STATUS_CODE_USER_NOT_EXISTS = List.of(204, 404);
    @Comment("Set 429 if you use Mojang or CloudFlare API")
    public List<Integer> STATUS_CODE_RATE_LIMIT = List.of(429);

    @Comment({
        "Sample Mojang API exists response: {\"name\":\"hevav\",\"id\":\"9c7024b2a48746b3b3934f397ae5d70f\"}",
        "Sample CloudFlare API exists response: {\"uuid\":\"9c7024b2a48746b3b3934f397ae5d70f\",\"username\":\"hevav\", ...}",
        "",
        "Sample Mojang API not exists response (sometimes can be empty): {\"path\":\"/users/profiles/minecraft/someletters1234566\",\"errorMessage\":\"Couldn't find any profile with that name\"}",
        "Sample CloudFlare API not exists response: {\"code\":404,\"error\":\"Not Found\",\"reason\":\"No user with the name 'someletters123456' was found\"}",
        "",
        "Responses with an invalid scheme will be identified as responses with a server error",
        "Set this parameter to [], to disable JSON scheme validation"
    })
    public List<String> USER_EXISTS_JSON_VALIDATOR_FIELDS = List.of("name", "id");
    public String JSON_UUID_FIELD = "id";
    public List<String> USER_NOT_EXISTS_JSON_VALIDATOR_FIELDS = List.of();

    @Comment({
        "If Mojang rate-limits your server, we cannot determine if the player is premium or not",
        "This option allows you to choose whether every player will be defined as premium or as cracked while Mojang is rate-limiting the server",
        "True - as premium; False - as cracked"
    })
    public boolean ON_RATE_LIMIT_PREMIUM = true;

    @Comment({
        "If Mojang API is down, we cannot determine if the player is premium or not",
        "This option allows you to choose whether every player will be defined as premium or as cracked while Mojang API is unavailable",
        "True - as premium; False - as cracked"
    })
    public boolean ON_SERVER_ERROR_PREMIUM = true;

    public List<String> REGISTER_COMMAND = List.of("/r", "/reg", "/register");
    public List<String> LOGIN_COMMAND = List.of("/l", "/log", "/login");
    public List<String> TOTP_COMMAND = List.of("/2fa", "/totp");
    public List<String> FORGOT_COMMAND = List.of("/forgot", "/forgotpassword");
    public List<String> RESET_COMMAND = List.of("/reset", "/resetpassword");
    public List<String> VERIFY_COMMAND = List.of("/mailverify", "/verifymail");

    @Comment("New players will be kicked with registrations-disabled-kick message")
    public boolean DISABLE_REGISTRATIONS = false;

    @Create
    public Settings.MAIN.MOD MOD;

    @Comment({
        "Implement the automatic login using the plugin, the LimboAuth client mod and optionally using a custom launcher",
        "See https://github.com/Elytrium/LimboAuth-ClientMod"
    })
    public static class MOD {

      public boolean ENABLED = true;

      @Comment("Should the plugin forbid logging in without a mod")
      public boolean LOGIN_ONLY_BY_MOD = false;

      @Comment("The key must be the same in the plugin config and in the server hash issuer, if you use it")
      @CustomSerializer(serializerClass = MD5KeySerializer.class)
      public byte[] VERIFY_KEY = null;

    }

    @Create
    public Settings.MAIN.WORLD_COORDS WORLD_COORDS;

    public static class WORLD_COORDS {

      public int X = 0;
      public int Y = 0;
      public int Z = 0;
    }

    @Create
    public MAIN.AUTH_COORDS AUTH_COORDS;

    public static class AUTH_COORDS {

      public double X = 0;
      public double Y = 0;
      public double Z = 0;
      public double YAW = 0;
      public double PITCH = 0;
    }

    @Create
    public Settings.MAIN.EMAIL EMAIL;

    @Comment({
        "SMTP settings for the password recovery e-mails. SECURITY can be STARTTLS (port 587), SSL (port 465) or NONE.",
        "The e-mail text is taken from the HTML templates in plugins/limboauth/mail/ (created on first start), edit them freely.",
        "Placeholders: {PLAYER} {CODE} {MINUTES} {SERVER} {SUPPORT_URL}"
    })
    public static class EMAIL {

      public boolean ENABLED = false;
      public String HOST = "smtp.example.com";
      public int PORT = 587;
      public String SECURITY = "STARTTLS";
      public String USERNAME = "no-reply@example.com";
      public String PASSWORD = "password";
      public String FROM_ADDRESS = "no-reply@example.com";
      public String FROM_NAME = "Syxlor";
      public String SERVER_NAME = "Syxlor";
      public String SUPPORT_URL = "https://discord.syxlorpvp.club";
      public int CODE_MINUTES = 15;
      public int RESEND_COOLDOWN_SECONDS = 60;
      public String RESET_SUBJECT = "Your password reset code";
      public String RESET_TEMPLATE = "mail/reset.html";
      @Comment({
          "E-mail verification: players with an unverified e-mail get a code and the verification screen every time they join.",
          "When verification-required is false, they can skip it with the Later button until they verify."
      })
      public boolean VERIFICATION_ENABLED = true;
      public boolean VERIFICATION_REQUIRED = false;
      public String VERIFY_SUBJECT = "Verify your e-mail address";
      public String VERIFY_TEMPLATE = "mail/verify.html";
    }

    @Create
    public Settings.MAIN.CRACKED_TITLE_SETTINGS CRACKED_TITLE_SETTINGS;

    public static class CRACKED_TITLE_SETTINGS {

      public int FADE_IN = 10;
      public int STAY = 70;
      public int FADE_OUT = 20;
      public boolean CLEAR_AFTER_LOGIN = false;

      public Title.Times toTimes() {
        return Title.Times.times(Ticks.duration(this.FADE_IN), Ticks.duration(this.STAY), Ticks.duration(this.FADE_OUT));
      }
    }

    @Create
    public Settings.MAIN.PREMIUM_TITLE_SETTINGS PREMIUM_TITLE_SETTINGS;

    public static class PREMIUM_TITLE_SETTINGS {

      public int FADE_IN = 10;
      public int STAY = 70;
      public int FADE_OUT = 20;

      public Title.Times toTimes() {
        return Title.Times.times(Ticks.duration(this.FADE_IN), Ticks.duration(this.STAY), Ticks.duration(this.FADE_OUT));
      }
    }

    @Create
    public Settings.MAIN.BACKEND_API BACKEND_API;

    public static class BACKEND_API {

      @Comment({
          "Should backend API be enabled?",
          "Required for PlaceholderAPI expansion to work (https://github.com/UserNugget/LimboAuth-Expansion)"
      })
      public boolean ENABLED = false;

      @Comment("Backend API token")
      public String TOKEN = Long.toString(ThreadLocalRandom.current().nextLong(Long.MAX_VALUE), 36);

      @Comment({
          "Available endpoints:",
          " premium_state, hash, totp_token, login_date, reg_date, token_issued_at,",
          " uuid, premium_uuid, ip, login_ip, token_issued_at"
      })
      public List<String> ENABLED_ENDPOINTS = List.of(
          "premium_state", "login_date", "reg_date", "uuid", "premium_uuid", "token_issued_at"
      );
    }

    @Create
    public MAIN.COMMAND_PERMISSION_STATE COMMAND_PERMISSION_STATE;

    @Comment({
        "Available values: FALSE, TRUE, PERMISSION",
        " FALSE - the command will be disallowed",
        " TRUE - the command will be allowed if player has false permission state",
        " PERMISSION - the command will be allowed if player has true permission state"
    })
    public static class COMMAND_PERMISSION_STATE {
      @Comment("Permission: limboauth.commands.changepassword")
      public CommandPermissionState CHANGE_PASSWORD = CommandPermissionState.PERMISSION;
      @Comment("Permission: limboauth.commands.destroysession")
      public CommandPermissionState DESTROY_SESSION = CommandPermissionState.PERMISSION;
      @Comment("Permission: limboauth.commands.premium")
      public CommandPermissionState PREMIUM = CommandPermissionState.PERMISSION;
      @Comment("Permission: limboauth.commands.email")
      public CommandPermissionState EMAIL = CommandPermissionState.PERMISSION;
      @Comment("Permission: limboauth.commands.totp")
      public CommandPermissionState TOTP = CommandPermissionState.PERMISSION;
      @Comment("Permission: limboauth.commands.unregister")
      public CommandPermissionState UNREGISTER = CommandPermissionState.PERMISSION;

      @Comment("Permission: limboauth.admin.forcechangepassword")
      public CommandPermissionState FORCE_CHANGE_PASSWORD = CommandPermissionState.PERMISSION;
      @Comment("Permission: limboauth.admin.forceregister")
      public CommandPermissionState FORCE_REGISTER = CommandPermissionState.PERMISSION;
      @Comment("Permission: limboauth.admin.forcelogin")
      public CommandPermissionState FORCE_LOGIN = CommandPermissionState.PERMISSION;
      @Comment("Permission: limboauth.admin.forceunregister")
      public CommandPermissionState FORCE_UNREGISTER = CommandPermissionState.PERMISSION;
      @Comment("Permission: limboauth.admin.reload")
      public CommandPermissionState RELOAD = CommandPermissionState.PERMISSION;
      public CommandPermissionState TESTMAIL = CommandPermissionState.PERMISSION;
      @Comment("Permission: limboauth.admin.help")
      public CommandPermissionState HELP = CommandPermissionState.TRUE;
    }

    /*
    @Create
    public Settings.MAIN.EVENTS_PRIORITIES EVENTS_PRIORITIES;

    @Comment("Available priorities: FIRST, EARLY, NORMAL, LATE, LAST")
    public static class EVENTS_PRIORITIES {

      public String PRE_LOGIN = "NORMAL";
      public String LOGIN_LIMBO_REGISTER = "NORMAL";
      public String SAFE_GAME_PROFILE_REQUEST = "NORMAL";
    }
    */

    @Create
    public MAIN.STRINGS STRINGS;

    public static class STRINGS {

      public String TESTMAIL_SENT = "{PRFX} <sprite:items:item/emerald> <#34D399>Test e-mail sent to </#34D399><#FDE68A>{0}</#FDE68A><#34D399>.</#34D399>";
      public String TESTMAIL_FAILED = "{PRFX} <sprite:items:item/barrier> <#F87171>Could not send the e-mail: </#F87171><#FDE68A>{0}</#FDE68A>";
      public String TESTMAIL_DISABLED = "{PRFX} <sprite:items:item/barrier> <#F87171>E-mail is disabled. Enable it in the EMAIL section of config.yml.</#F87171>";
      public String TESTMAIL_USAGE = "{PRFX} <sprite:items:item/writable_book> <#94A3B8>Usage:</#94A3B8> <#F0ABFC>/limboauth testmail [address]</#F0ABFC>";
      public String RELOAD = "{PRFX} <sprite:items:item/emerald> <#34D399>Configuration reloaded.</#34D399>";
      public String ERROR_OCCURRED = "{PRFX} <sprite:items:item/redstone> <#F87171>An internal error occurred. Please try again or contact support.</#F87171>";
      public String RATELIMITED = "{PRFX} <sprite:items:item/glowstone_dust> <#FBBF24>You are doing that too quickly. Please wait a moment.</#FBBF24>";
      public String DATABASE_ERROR_KICK = "{PRFX}{NL}{NL}<sprite:items:item/redstone> <#F87171><b>Database error</b></#F87171>{NL}<#94A3B8>We could not load your account right now. Please try again in a moment.</#94A3B8>";

      public String NOT_PLAYER = "{PRFX} <sprite:items:item/barrier> <#F87171>This command can only be used by players.</#F87171>";
      public String NOT_REGISTERED = "{PRFX} <sprite:items:item/barrier> <#F87171>This account is not registered, or it is a premium account.</#F87171>";
      public String CRACKED_COMMAND = "{PRFX} <sprite:items:item/diamond> <#F87171>This command is not available for premium accounts.</#F87171>";
      public String WRONG_PASSWORD = "{PRFX} <sprite:items:item/redstone> <#F87171>Incorrect password.</#F87171>";

      public String NICKNAME_INVALID_KICK = "{PRFX}{NL}{NL}<sprite:items:item/name_tag> <#F87171><b>Invalid username</b></#F87171>{NL}<#94A3B8>Your username contains characters that are not allowed. Change it and join again.</#94A3B8>";
      public String RECONNECT_KICK = "{PRFX}{NL}{NL}<sprite:items:item/ender_eye> <#38BDF8><b>Reconnect required</b></#38BDF8>{NL}<#94A3B8>Please reconnect to finish verifying your account.</#94A3B8>";

      @Comment("6 hours by default in ip-limit-valid-time")
      public String IP_LIMIT_KICK = "{PRFX}{NL}{NL}<sprite:items:item/barrier> <#F87171><b>Account limit reached</b></#F87171>{NL}<#94A3B8>Too many accounts were registered from your IP address. Try again later or contact support.</#94A3B8>";
      public String WRONG_NICKNAME_CASE_KICK = "{PRFX}{NL}{NL}<sprite:items:item/name_tag> <#FBBF24><b>Wrong username spelling</b></#FBBF24>{NL}<#94A3B8>Join as {0} instead of {1}.</#94A3B8>";

      public String BOSSBAR = "<sprite:items:item/glowstone_dust> <#FBBF24>Log in within</#FBBF24> <#FDE68A>{0}s</#FDE68A>";
      public String TIMES_UP = "{PRFX}{NL}{NL}<sprite:items:item/glowstone_dust> <#FBBF24><b>Time is up</b></#FBBF24>{NL}<#94A3B8>You did not log in in time. Reconnect and try again.</#94A3B8>";

      @Comment(value = "Can be empty.", at = Comment.At.SAME_LINE)
      public String LOGIN_PREMIUM = "{PRFX} <sprite:items:item/diamond> <#34D399>Premium account detected. You were logged in automatically.</#34D399>";
      @Comment(value = "Can be empty.", at = Comment.At.SAME_LINE)
      public String LOGIN_PREMIUM_TITLE = "<sprite:items:item/diamond> <#E2E8F0><b>Welcome</b></#E2E8F0>";
      @Comment(value = "Can be empty.", at = Comment.At.SAME_LINE)
      public String LOGIN_PREMIUM_SUBTITLE = "<#94A3B8>Premium account verified</#94A3B8>";
      @Comment(value = "Can be empty.", at = Comment.At.SAME_LINE)
      public String LOGIN_FLOODGATE = "{PRFX} <sprite:items:item/diamond> <#34D399>Bedrock account detected. You were logged in automatically.</#34D399>";
      @Comment(value = "Can be empty.", at = Comment.At.SAME_LINE)
      public String LOGIN_FLOODGATE_TITLE = "<sprite:items:item/diamond> <#E2E8F0><b>Welcome</b></#E2E8F0>";
      @Comment(value = "Can be empty.", at = Comment.At.SAME_LINE)
      public String LOGIN_FLOODGATE_SUBTITLE = "<#94A3B8>Bedrock account verified</#94A3B8>";

      public String LOGIN = "{PRFX} <sprite:items:item/iron_door> <#38BDF8>Log in with </#38BDF8><#F0ABFC>/login [password]</#F0ABFC><#38BDF8>. </#38BDF8><#FDE68A>{0}</#FDE68A><#38BDF8> attempts remaining. Forgot your password? Use </#38BDF8><#F0ABFC>/forgot</#F0ABFC><#38BDF8>.</#38BDF8>";
      public String LOGIN_WRONG_PASSWORD = "{PRFX} <sprite:items:item/redstone> <#F87171>Incorrect password. </#F87171><#FDE68A>{0}</#FDE68A><#F87171> attempts remaining.</#F87171>";
      public String LOGIN_WRONG_PASSWORD_KICK = "{PRFX}{NL}{NL}<sprite:items:item/redstone> <#F87171><b>Too many failed attempts</b></#F87171>{NL}<#94A3B8>You entered the wrong password too many times.</#94A3B8>";
      public String LOGIN_SUCCESSFUL = "{PRFX} <sprite:items:item/emerald> <#34D399>Logged in successfully.</#34D399>";
      @Comment(value = "Can be empty.", at = Comment.At.SAME_LINE)
      public String LOGIN_TITLE = "<sprite:items:item/iron_door> <#8B5CF6><b>Log in</b></#8B5CF6>";
      @Comment(value = "Can be empty.", at = Comment.At.SAME_LINE)
      public String LOGIN_SUBTITLE = "<#94A3B8>/login [password]  ·  {0} attempts left</#94A3B8>";
      @Comment(value = "Can be empty.", at = Comment.At.SAME_LINE)
      public String LOGIN_SUCCESSFUL_TITLE = "<sprite:items:item/emerald> <#34D399><b>Welcome back</b></#34D399>";
      @Comment(value = "Can be empty.", at = Comment.At.SAME_LINE)
      public String LOGIN_SUCCESSFUL_SUBTITLE = "<#94A3B8>You are now logged in</#94A3B8>";

      @Comment("Or if register-need-repeat-password set to false remove the \"<repeat password>\" part.")
      public String REGISTER = "{PRFX} <sprite:items:item/writable_book> <#38BDF8>Create an account with </#38BDF8><#F0ABFC>/register [password] [repeat password] [email]</#F0ABFC><#38BDF8>.</#38BDF8>";
      public String REGISTER_DIFFERENT_PASSWORDS = "{PRFX} <sprite:items:item/redstone> <#F87171>The passwords do not match.</#F87171>";
      public String REGISTER_PASSWORD_TOO_SHORT = "{PRFX} <sprite:items:item/redstone> <#F87171>That password is too short. Choose a longer one.</#F87171>";
      public String REGISTER_PASSWORD_TOO_LONG = "{PRFX} <sprite:items:item/redstone> <#F87171>That password is too long. Choose a shorter one.</#F87171>";
      public String REGISTER_PASSWORD_UNSAFE = "{PRFX} <sprite:items:item/redstone> <#F87171>That password is too easy to guess. Choose a stronger one.</#F87171>";
      public String REGISTER_SUCCESSFUL = "{PRFX} <sprite:items:item/emerald> <#34D399>Account created successfully.</#34D399>";
      @Comment(value = "Can be empty.", at = Comment.At.SAME_LINE)
      public String REGISTER_TITLE = "<sprite:items:item/writable_book> <#8B5CF6><b>Create an account</b></#8B5CF6>";
      @Comment(value = "Can be empty.", at = Comment.At.SAME_LINE)
      public String REGISTER_SUBTITLE = "<#94A3B8>/register [password] [repeat] [email]</#94A3B8>";
      @Comment(value = "Can be empty.", at = Comment.At.SAME_LINE)
      public String REGISTER_SUCCESSFUL_TITLE = "<sprite:items:item/emerald> <#34D399><b>Account created</b></#34D399>";
      @Comment(value = "Can be empty.", at = Comment.At.SAME_LINE)
      public String REGISTER_SUCCESSFUL_SUBTITLE = "<#94A3B8>You are all set</#94A3B8>";

      public String UNREGISTER_SUCCESSFUL = "{PRFX}{NL}{NL}<sprite:items:item/emerald> <#34D399><b>Account removed</b></#34D399>{NL}<#94A3B8>Your account was unregistered. Rejoin to register again.</#94A3B8>";
      public String UNREGISTER_USAGE = "{PRFX} <sprite:items:item/writable_book> <#94A3B8>Usage:</#94A3B8> <#F0ABFC>/unregister [password] confirm</#F0ABFC>";

      public String PREMIUM_SUCCESSFUL = "{PRFX}{NL}{NL}<sprite:items:item/diamond> <#34D399><b>Premium enabled</b></#34D399>{NL}<#94A3B8>Your account is now premium. Rejoin using your premium Minecraft account.</#94A3B8>";
      public String ALREADY_PREMIUM = "{PRFX} <sprite:items:item/diamond> <#F87171>Your account is already premium.</#F87171>";
      public String NOT_PREMIUM = "{PRFX} <sprite:items:item/diamond> <#F87171>Your account is not premium.</#F87171>";
      public String PREMIUM_USAGE = "{PRFX} <sprite:items:item/writable_book> <#94A3B8>Usage:</#94A3B8> <#F0ABFC>/premium [password] confirm</#F0ABFC>";

      public String EVENT_CANCELLED = "{PRFX} <sprite:items:item/barrier> <#F87171>Authorization was cancelled.</#F87171>";

      public String FORCE_UNREGISTER_SUCCESSFUL = "{PRFX} <sprite:items:item/emerald> <#34D399><#FDE68A>{0}</#FDE68A> was unregistered.</#34D399>";
      public String FORCE_UNREGISTER_KICK = "{PRFX}{NL}{NL}<sprite:items:item/paper> <#FBBF24><b>Account removed</b></#FBBF24>{NL}<#94A3B8>An administrator unregistered your account.</#94A3B8>";
      public String FORCE_UNREGISTER_NOT_SUCCESSFUL = "{PRFX} <sprite:items:item/barrier> <#F87171>Could not unregister <#FDE68A>{0}</#FDE68A>. The player may never have joined.</#F87171>";
      public String FORCE_UNREGISTER_USAGE = "{PRFX} <sprite:items:item/writable_book> <#94A3B8>Usage:</#94A3B8> <#F0ABFC>/forceunregister [username]</#F0ABFC>";

      public String REGISTRATIONS_DISABLED_KICK = "{PRFX}{NL}{NL}<sprite:items:item/barrier> <#FBBF24><b>Registration closed</b></#FBBF24>{NL}<#94A3B8>New registrations are currently disabled.</#94A3B8>";

      public String CHANGE_PASSWORD_SUCCESSFUL = "{PRFX} <sprite:items:item/emerald> <#34D399>Your password was changed.</#34D399>";
      @Comment("Or if change-password-need-old-pass set to false remove the \"<old password>\" part.")
      public String CHANGE_PASSWORD_USAGE = "{PRFX} <sprite:items:item/writable_book> <#94A3B8>Usage:</#94A3B8> <#F0ABFC>/changepassword [old password] [new password]</#F0ABFC>";

      public String FORCE_CHANGE_PASSWORD_SUCCESSFUL = "{PRFX} <sprite:items:item/emerald> <#34D399>Changed the password of <#FDE68A>{0}</#FDE68A>.</#34D399>";
      public String FORCE_CHANGE_PASSWORD_MESSAGE = "{PRFX} <sprite:items:item/name_tag> <#34D399>An administrator changed your password to <#FDE68A>{0}</#FDE68A>.</#34D399>";
      public String FORCE_CHANGE_PASSWORD_NOT_SUCCESSFUL = "{PRFX} <sprite:items:item/barrier> <#F87171>Could not change the password of <#FDE68A>{0}</#FDE68A>. The player may never have joined.</#F87171>";
      public String FORCE_CHANGE_PASSWORD_NOT_REGISTERED = "{PRFX} <sprite:items:item/name_tag> <#F87171><#FDE68A>{0}</#FDE68A> is not registered.</#F87171>";
      public String FORCE_CHANGE_PASSWORD_USAGE = "{PRFX} <sprite:items:item/writable_book> <#94A3B8>Usage:</#94A3B8> <#F0ABFC>/forcechangepassword [username] [new password]</#F0ABFC>";

      public String FORCE_REGISTER_USAGE = "{PRFX} <sprite:items:item/writable_book> <#94A3B8>Usage:</#94A3B8> <#F0ABFC>/forceregister [username] [password]</#F0ABFC>";
      public String FORCE_REGISTER_INCORRECT_NICKNAME = "{PRFX} <sprite:items:item/name_tag> <#F87171>That username contains characters that are not allowed.</#F87171>";
      public String FORCE_REGISTER_TAKEN_NICKNAME = "{PRFX} <sprite:items:item/name_tag> <#F87171>That username is already taken.</#F87171>";
      public String FORCE_REGISTER_SUCCESSFUL = "{PRFX} <sprite:items:item/emerald> <#34D399>Registered <#FDE68A>{0}</#FDE68A> successfully.</#34D399>";
      public String FORCE_REGISTER_NOT_SUCCESSFUL = "{PRFX} <sprite:items:item/barrier> <#F87171>Could not register <#FDE68A>{0}</#FDE68A>.</#F87171>";

      public String FORCE_LOGIN_USAGE = "{PRFX} <sprite:items:item/writable_book> <#94A3B8>Usage:</#94A3B8> <#F0ABFC>/forcelogin [username]</#F0ABFC>";
      public String FORCE_LOGIN_SUCCESSFUL = "{PRFX} <sprite:items:item/iron_door> <#34D399>Logged in <#FDE68A>{0}</#FDE68A> successfully.</#34D399>";
      public String FORCE_LOGIN_UNKNOWN_PLAYER = "{PRFX} <sprite:items:item/name_tag> <#F87171>No player named <#FDE68A>{0}</#FDE68A> is waiting to log in.</#F87171>";

      public String TOTP = "{PRFX} <sprite:items:item/ender_eye> <#38BDF8>Enter your two-factor code with </#38BDF8><#F0ABFC>/2fa [code]</#F0ABFC><#38BDF8>.</#38BDF8>";
      @Comment(value = "Can be empty.", at = Comment.At.SAME_LINE)
      public String TOTP_TITLE = "<sprite:items:item/ender_eye> <#8B5CF6><b>Two-factor authentication</b></#8B5CF6>";
      @Comment(value = "Can be empty.", at = Comment.At.SAME_LINE)
      public String TOTP_SUBTITLE = "<#94A3B8>/2fa [code]</#94A3B8>";
      public String TOTP_SUCCESSFUL = "{PRFX} <sprite:items:item/ender_eye> <#34D399>Two-factor authentication is now enabled.</#34D399>";
      public String TOTP_DISABLED = "{PRFX} <sprite:items:item/ender_eye> <#34D399>Two-factor authentication is now disabled.</#34D399>";
      @Comment("Or if totp-need-pass set to false remove the \"<current password>\" part.")
      public String TOTP_USAGE = "{PRFX} <sprite:items:item/writable_book> <#94A3B8>Usage:</#94A3B8> <#F0ABFC>/2fa enable [password]</#F0ABFC> <#94A3B8>or</#94A3B8> <#F0ABFC>/2fa disable [code]</#F0ABFC>";
      public String TOTP_WRONG = "{PRFX} <sprite:items:item/ender_eye> <#F87171>Incorrect two-factor code.</#F87171>";
      public String TOTP_ALREADY_ENABLED = "{PRFX} <sprite:items:item/ender_eye> <#F87171>Two-factor authentication is already enabled. Disable it with <#FDE68A>/2fa disable [code]</#FDE68A>.</#F87171>";
      public String TOTP_QR = "{PRFX} <sprite:items:item/ender_eye> <#2DD4BF><u>Click here to open the QR code in your browser.</u></#2DD4BF>";
      public String TOTP_TOKEN = "{PRFX} <sprite:items:item/ender_eye> <#34D399>Your 2FA secret <#94A3B8>(click to copy)</#94A3B8>: <#FDE68A>{0}</#FDE68A></#34D399>";
      public String TOTP_RECOVERY = "{PRFX} <sprite:items:item/ender_eye> <#34D399>Your recovery codes <#94A3B8>(click to copy)</#94A3B8>: <#FDE68A>{0}</#FDE68A></#34D399>";

      public String DESTROY_SESSION_SUCCESSFUL = "{PRFX} <sprite:items:item/paper> <#FBBF24>Your session was destroyed. You will need to log in again after reconnecting.</#FBBF24>";

      public String EMAIL_INVALID = "{PRFX} <sprite:items:item/name_tag> <#F87171>That e-mail address is not valid.</#F87171>";
      public String EMAIL_SET_SUCCESSFUL = "{PRFX} <sprite:items:item/name_tag> <#34D399>E-mail saved: <#FDE68A>{0}</#FDE68A></#34D399>";
      public String EMAIL_USAGE = "{PRFX} <sprite:items:item/writable_book> <#94A3B8>Usage:</#94A3B8> <#F0ABFC>/email [address]</#F0ABFC>";
      public String FORGOT_SENT = "{PRFX} <sprite:items:item/paper> <#34D399>We sent a reset code to <#FDE68A>{0}</#FDE68A>. Enter it with <#F0ABFC>/reset [code]</#F0ABFC>.</#34D399>";
      public String FORGOT_NO_EMAIL = "{PRFX} <sprite:items:item/name_tag> <#F87171>No e-mail address is saved for this account.</#F87171>{NL}<#94A3B8>Need help? </#94A3B8><click:open_url:https://discord.syxlorpvp.club><u><#2DD4BF>discord.syxlorpvp.club</#2DD4BF></u></click>";
      public String FORGOT_DISABLED = "{PRFX} <sprite:items:item/name_tag> <#F87171>Password recovery by e-mail is not available right now.</#F87171>{NL}<#94A3B8>Need help? </#94A3B8><click:open_url:https://discord.syxlorpvp.club><u><#2DD4BF>discord.syxlorpvp.club</#2DD4BF></u></click>";
      public String FORGOT_FAILED = "{PRFX} <sprite:items:item/redstone> <#F87171>We could not send the e-mail. Please try again later.</#F87171>{NL}<#94A3B8>Need help? </#94A3B8><click:open_url:https://discord.syxlorpvp.club><u><#2DD4BF>discord.syxlorpvp.club</#2DD4BF></u></click>";
      public String FORGOT_COOLDOWN = "{PRFX} <sprite:items:item/glowstone_dust> <#FBBF24>Please wait a moment before requesting another code.</#FBBF24>";
      public String RESET_USAGE = "{PRFX} <sprite:items:item/writable_book> <#94A3B8>Usage:</#94A3B8> <#F0ABFC>/reset [code]</#F0ABFC> <#94A3B8>then</#94A3B8> <#F0ABFC>/reset [new password]</#F0ABFC>";
      public String RESET_WRONG_CODE = "{PRFX} <sprite:items:item/redstone> <#F87171>That code is incorrect or has expired.</#F87171>";
      public String RESET_NOT_REQUESTED = "{PRFX} <sprite:items:item/paper> <#F87171>Request a reset code first with <#FDE68A>/forgot</#FDE68A>.</#F87171>";
      public String RESET_SUCCESSFUL = "{PRFX} <sprite:items:item/emerald> <#34D399>Your password was changed.</#34D399>";
      public String DIALOG_EMAIL_LABEL = "<sprite:items:item/name_tag> <#CBD5E1>E-mail (for password recovery)</#CBD5E1>";
      public String DIALOG_FORGOT_BUTTON = "<sprite:items:item/paper> <#FBBF24><b>Forgot password</b></#FBBF24>";
      public String DIALOG_RESET_TITLE = "<sprite:items:item/paper> <gradient:#8B5CF6:#38BDF8><b>Reset your password</b></gradient>";
      public String DIALOG_RESET_BODY = "<#E2E8F0>We sent a code to </#E2E8F0><#FDE68A>{0}</#FDE68A><#E2E8F0>.</#E2E8F0>{NL}<#E2E8F0>Enter it below and press Verify.</#E2E8F0>{NL}<#94A3B8>Need help? </#94A3B8><click:open_url:https://discord.syxlorpvp.club><u><#2DD4BF>discord.syxlorpvp.club</#2DD4BF></u></click>";
      public String DIALOG_CODE_LABEL = "<sprite:items:item/paper> <#CBD5E1>Code</#CBD5E1>";
      public String DIALOG_NEW_PASSWORD_LABEL = "<sprite:items:item/iron_door> <#CBD5E1>New password</#CBD5E1>";
      public String DIALOG_RESET_BUTTON = "<sprite:items:item/emerald> <#34D399><b>Verify</b></#34D399>";
      public String DIALOG_BACK_BUTTON = "<sprite:items:item/barrier> <#FBBF24><b>Back</b></#FBBF24>";
      public String DIALOG_SUPPORT = "<#94A3B8>Need help? </#94A3B8><click:open_url:https://discord.syxlorpvp.club><u><#2DD4BF>discord.syxlorpvp.club</#2DD4BF></u></click>";

      public String RESET_CODE_ACCEPTED = "{PRFX} <sprite:items:item/emerald> <#34D399>Code accepted. Choose a new password with <#F0ABFC>/reset [new password]</#F0ABFC>.</#34D399>";
      public String VERIFY_USAGE = "{PRFX} <sprite:items:item/writable_book> <#94A3B8>Usage:</#94A3B8> <#F0ABFC>/mailverify [code]</#F0ABFC>";
      public String VERIFY_PROMPT = "{PRFX} <sprite:items:item/name_tag> <#38BDF8>Please verify your e-mail. We sent a code to <#FDE68A>{0}</#FDE68A>. Enter it with <#F0ABFC>/mailverify [code]</#F0ABFC>.</#38BDF8>";
      public String VERIFY_TITLE = "<sprite:items:item/name_tag> <#8B5CF6><b>Verify your e-mail</b></#8B5CF6>";
      public String VERIFY_SUBTITLE = "<#94A3B8>/mailverify [code]</#94A3B8>";
      public String VERIFY_SENT = "{PRFX} <sprite:items:item/paper> <#34D399>We sent a verification code to <#FDE68A>{0}</#FDE68A>.</#34D399>";
      public String VERIFY_FAILED = "{PRFX} <sprite:items:item/redstone> <#F87171>We could not send the verification e-mail. Press Resend to try again.</#F87171>{NL}<#94A3B8>Need help? </#94A3B8><click:open_url:https://discord.syxlorpvp.club><u><#2DD4BF>discord.syxlorpvp.club</#2DD4BF></u></click>";
      public String VERIFY_WRONG = "{PRFX} <sprite:items:item/redstone> <#F87171>That verification code is incorrect.</#F87171>";
      public String VERIFY_EXPIRED = "{PRFX} <sprite:items:item/glowstone_dust> <#F87171>That code has expired. Press Resend to get a new one.</#F87171>";
      public String VERIFY_NOT_PENDING = "{PRFX} <sprite:items:item/paper> <#F87171>There is nothing to verify right now.</#F87171>";
      public String VERIFY_SUCCESSFUL = "{PRFX} <sprite:items:item/emerald> <#34D399>Your e-mail address is verified.</#34D399>";
      public String VERIFY_REQUIRED = "{PRFX} <sprite:items:item/barrier> <#F87171>You must verify your e-mail address before you can play.</#F87171>";
      public String VERIFY_SKIPPED = "{PRFX} <sprite:items:item/glowstone_dust> <#FBBF24>Your e-mail is not verified yet. We will ask again next time you join.</#FBBF24>";
      public String DIALOG_VERIFY_TITLE = "<sprite:items:item/name_tag> <gradient:#8B5CF6:#38BDF8><b>Verify your e-mail</b></gradient>";
      public String DIALOG_VERIFY_BODY = "<#E2E8F0>We sent a code to </#E2E8F0><#FDE68A>{0}</#FDE68A><#E2E8F0>.</#E2E8F0>{NL}<#E2E8F0>Enter it below and press Verify.</#E2E8F0>{NL}<#94A3B8>Need help? </#94A3B8><click:open_url:https://discord.syxlorpvp.club><u><#2DD4BF>discord.syxlorpvp.club</#2DD4BF></u></click>";
      public String DIALOG_VERIFY_BUTTON = "<sprite:items:item/emerald> <#34D399><b>Verify</b></#34D399>";
      public String DIALOG_RESEND_BUTTON = "<sprite:items:item/paper> <#38BDF8><b>Resend code</b></#38BDF8>";
      public String DIALOG_SKIP_BUTTON = "<sprite:items:item/glowstone_dust> <#FBBF24><b>Later</b></#FBBF24>";
      public String DIALOG_RESET_PASSWORD_TITLE = "<sprite:items:item/iron_door> <gradient:#8B5CF6:#38BDF8><b>Choose a new password</b></gradient>";
      public String DIALOG_RESET_PASSWORD_BODY = "<#E2E8F0>Your code is correct. Choose a new password for your account.</#E2E8F0>";
      public String DIALOG_RESET_PASSWORD_BUTTON = "<sprite:items:item/emerald> <#34D399><b>Change password</b></#34D399>";

      @Comment("Dialog (GUI) texts, shown to Minecraft 1.21.6+ clients when use-dialogs is enabled. Older clients use the chat commands.")
      public String DIALOG_REGISTER_TITLE = "<sprite:items:item/writable_book> <gradient:#8B5CF6:#38BDF8><b>Create your account</b></gradient>";
      public String DIALOG_REGISTER_BODY = "<#E2E8F0>Choose a password to protect your account.</#E2E8F0>{NL}<#94A3B8>Your password is visible while you type, so make sure nobody is watching.</#94A3B8>{NL}<#94A3B8>Your e-mail is used to recover your password.</#94A3B8>";
      public String DIALOG_LOGIN_TITLE = "<sprite:items:item/iron_door> <gradient:#8B5CF6:#38BDF8><b>Welcome back</b></gradient>";
      public String DIALOG_LOGIN_BODY = "<#E2E8F0>Enter your password to continue.</#E2E8F0>{NL}<#FDE68A>{0}</#FDE68A> <#94A3B8>attempts remaining</#94A3B8>{NL}<#94A3B8>Need help? </#94A3B8><click:open_url:https://discord.syxlorpvp.club><u><#2DD4BF>discord.syxlorpvp.club</#2DD4BF></u></click>";
      public String DIALOG_TOTP_TITLE = "<sprite:items:item/ender_eye> <gradient:#8B5CF6:#38BDF8><b>Two-factor authentication</b></gradient>";
      public String DIALOG_TOTP_BODY = "<#E2E8F0>Enter the 6-digit code from your authenticator app.</#E2E8F0>";
      public String DIALOG_PASSWORD_LABEL = "<sprite:items:item/iron_door> <#CBD5E1>Password</#CBD5E1>";
      public String DIALOG_REPEAT_PASSWORD_LABEL = "<sprite:items:item/iron_door> <#CBD5E1>Repeat password</#CBD5E1>";
      public String DIALOG_TOTP_LABEL = "<sprite:items:item/ender_eye> <#CBD5E1>Code</#CBD5E1>";
      public String DIALOG_REGISTER_BUTTON = "<sprite:items:item/emerald> <#34D399><b>Register</b></#34D399>";
      public String DIALOG_LOGIN_BUTTON = "<sprite:items:item/emerald> <#34D399><b>Log in</b></#34D399>";
      public String DIALOG_TOTP_BUTTON = "<sprite:items:item/emerald> <#34D399><b>Verify</b></#34D399>";
      public String DIALOG_QUIT_BUTTON = "<sprite:items:item/barrier> <#F87171><b>Leave</b></#F87171>";
      public String DIALOG_ERROR_PREFIX = "";
      public String DIALOG_QUIT_KICK = "{PRFX}{NL}{NL}<sprite:items:item/barrier> <#94A3B8><b>Disconnected</b></#94A3B8>{NL}<#94A3B8>You left the login screen.</#94A3B8>";

      public String MOD_SESSION_EXPIRED = "{PRFX} <sprite:items:item/glowstone_dust> <#FBBF24>Your session expired. Please log in again.</#FBBF24>";
    }
  }

  @Create
  public DATABASE DATABASE;

  @Comment("Database settings")
  public static class DATABASE {

    @Comment("Database type: mariadb, mysql, postgresql, sqlite or h2.")
    public DatabaseLibrary STORAGE_TYPE = DatabaseLibrary.H2;

    @Comment("Settings for Network-based database (like MySQL, PostgreSQL): ")
    public String HOSTNAME = "127.0.0.1:3306";
    public String USER = "user";
    public String PASSWORD = "password";
    public String DATABASE = "limboauth";
    public String CONNECTION_PARAMETERS = "?autoReconnect=true&initialTimeout=1&useSSL=false";
  }

  public static class MD5KeySerializer extends ConfigSerializer<byte[], String> {

    private final MessageDigest md5;
    private final Random random;
    private String originalValue;

    @SuppressFBWarnings("CT_CONSTRUCTOR_THROW")
    public MD5KeySerializer() throws NoSuchAlgorithmException {
      super(byte[].class, String.class);
      this.md5 = MessageDigest.getInstance("MD5");
      this.random = new SecureRandom();
    }

    @Override
    public String serialize(byte[] from) {
      if (this.originalValue == null || this.originalValue.isEmpty()) {
        this.originalValue = generateRandomString(24);
      }

      return this.originalValue;
    }

    @Override
    public byte[] deserialize(String from) {
      this.originalValue = from;
      return this.md5.digest(from.getBytes(StandardCharsets.UTF_8));
    }

    private String generateRandomString(int length) {
      String chars = "AaBbCcDdEeFfGgHhIiJjKkLlMmNnOoPpQqRrSsTtUuVvWwXxYyZz1234567890";
      StringBuilder builder = new StringBuilder();
      for (int i = 0; i < length; i++) {
        builder.append(chars.charAt(this.random.nextInt(chars.length())));
      }
      return builder.toString();
    }
  }
}
