package net.elytrium.limboauth.mail;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.Locale;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import net.elytrium.limboauth.Settings;

/**
 * Sends the password recovery e-mails through SMTP, without any extra dependency.
 */
public final class Mailer {

  private static final Pattern EMAIL = Pattern.compile("^[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}$");

  private final Path dataDirectory;

  public Mailer(Path dataDirectory) {
    this.dataDirectory = dataDirectory;
  }

  public static boolean isValidAddress(String address) {
    return address.length() <= 254 && EMAIL.matcher(address).matches();
  }

  public static String mask(String address) {
    int at = address.indexOf('@');
    if (at <= 1) {
      return address;
    }

    return address.charAt(0) + "***" + address.substring(at);
  }

  public boolean isEnabled() {
    return Settings.IMP.MAIN.EMAIL.ENABLED;
  }

  /**
   * Creates the editable template files if they do not exist yet.
   */
  public void ensureTemplates() {
    this.ensureTemplate(Settings.IMP.MAIN.EMAIL.RESET_TEMPLATE, "/mail/reset.html");
    this.ensureTemplate(Settings.IMP.MAIN.EMAIL.VERIFY_TEMPLATE, "/mail/verify.html");
  }

  private void ensureTemplate(String file, String resource) {
    try {
      Path target = this.dataDirectory.resolve(file);
      if (!Files.exists(target)) {
        Files.createDirectories(target.getParent());
        try (InputStream in = Mailer.class.getResourceAsStream(resource)) {
          if (in != null) {
            Files.write(target, in.readAllBytes());
          }
        }
      }
    } catch (IOException ignored) {
      // The built-in template is used when the file can not be created.
    }
  }

  public void sendResetCode(String to, String player, String code) throws IOException {
    Settings.MAIN.EMAIL cfg = Settings.IMP.MAIN.EMAIL;
    this.sendCode(to, player, code, cfg.RESET_TEMPLATE, "/mail/reset.html", cfg.RESET_SUBJECT,
        "Your " + cfg.SERVER_NAME + " password reset code is: ");
  }

  public void sendTest(String to) throws IOException {
    this.sendVerifyCode(to, "Test", "000000");
  }

  public void sendVerifyCode(String to, String player, String code) throws IOException {
    Settings.MAIN.EMAIL cfg = Settings.IMP.MAIN.EMAIL;
    this.sendCode(to, player, code, cfg.VERIFY_TEMPLATE, "/mail/verify.html", cfg.VERIFY_SUBJECT,
        "Your " + cfg.SERVER_NAME + " e-mail verification code is: ");
  }

  private void sendCode(String to, String player, String code, String templateFile, String resource, String subject, String textIntro)
      throws IOException {
    Settings.MAIN.EMAIL cfg = Settings.IMP.MAIN.EMAIL;
    if (!isValidAddress(to)) {
      throw new IOException("Invalid recipient");
    }

    String html = this.loadTemplate(templateFile, resource);
    html = html.replace("{PLAYER}", escape(player))
        .replace("{CODE}", escape(code))
        .replace("{MINUTES}", String.valueOf(cfg.CODE_MINUTES))
        .replace("{SERVER}", escape(cfg.SERVER_NAME))
        .replace("{SUPPORT_URL}", escape(cfg.SUPPORT_URL));
    String text = "Hi " + player + ",\n\n" + textIntro + code
        + "\nIt is valid for " + cfg.CODE_MINUTES + " minutes. If you did not ask for it, ignore this e-mail.\n\nSupport: " + cfg.SUPPORT_URL + "\n";

    send(cfg, to, subject, html, text);
  }

  private String loadTemplate(String templateFile, String resource) throws IOException {
    Path file = this.dataDirectory.resolve(templateFile);
    if (Files.exists(file)) {
      return Files.readString(file, StandardCharsets.UTF_8);
    }

    try (InputStream in = Mailer.class.getResourceAsStream(resource)) {
      if (in == null) {
        throw new IOException("Missing mail template");
      }

      return new String(in.readAllBytes(), StandardCharsets.UTF_8);
    }
  }

  private static String escape(String value) {
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
  }

  private static String encodeHeader(String value) {
    return "=?UTF-8?B?" + Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8)) + "?=";
  }

  private static String base64Body(String value) {
    return Base64.getMimeEncoder(76, "\r\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(value.getBytes(StandardCharsets.UTF_8));
  }

  private static void send(Settings.MAIN.EMAIL cfg, String to, String subject, String html, String text) throws IOException {
    String security = cfg.SECURITY.toUpperCase(Locale.ROOT);
    Socket socket = new Socket();
    socket.connect(new InetSocketAddress(cfg.HOST, cfg.PORT), 10_000);
    socket.setSoTimeout(15_000);
    if (security.equals("SSL")) {
      socket = ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(socket, cfg.HOST, cfg.PORT, true);
      ((SSLSocket) socket).startHandshake();
    }

    try {
      BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
      BufferedWriter out = new BufferedWriter(new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8));
      expect(read(in), 220);
      String caps = command(out, in, "EHLO limboauth", 250);

      if (security.equals("STARTTLS")) {
        command(out, in, "STARTTLS", 220);
        socket = ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(socket, cfg.HOST, cfg.PORT, true);
        ((SSLSocket) socket).startHandshake();
        in = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
        out = new BufferedWriter(new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8));
        caps = command(out, in, "EHLO limboauth", 250);
      }

      if (!cfg.USERNAME.isEmpty()) {
        String upper = caps.toUpperCase(Locale.ROOT);
        if (upper.contains("AUTH") && !upper.contains("LOGIN") && upper.contains("PLAIN")) {
          String plain = "\0" + cfg.USERNAME + "\0" + cfg.PASSWORD;
          command(out, in, "AUTH PLAIN " + Base64.getEncoder().encodeToString(plain.getBytes(StandardCharsets.UTF_8)), 235);
        } else {
          command(out, in, "AUTH LOGIN", 334);
          command(out, in, Base64.getEncoder().encodeToString(cfg.USERNAME.getBytes(StandardCharsets.UTF_8)), 334);
          command(out, in, Base64.getEncoder().encodeToString(cfg.PASSWORD.getBytes(StandardCharsets.UTF_8)), 235);
        }
      }

      command(out, in, "MAIL FROM:<" + cfg.FROM_ADDRESS + ">", 250);
      command(out, in, "RCPT TO:<" + to + ">", 250);
      command(out, in, "DATA", 354);

      String boundary = "=_limboauth_" + UUID.randomUUID().toString().replace("-", "");
      StringBuilder message = new StringBuilder();
      message.append("From: ").append(encodeHeader(cfg.FROM_NAME)).append(" <").append(cfg.FROM_ADDRESS).append(">\r\n");
      message.append("To: <").append(to).append(">\r\n");
      message.append("Subject: ").append(encodeHeader(subject)).append("\r\n");
      message.append("Date: ").append(DateTimeFormatter.RFC_1123_DATE_TIME.format(ZonedDateTime.now())).append("\r\n");
      message.append("Message-ID: <").append(UUID.randomUUID()).append('@').append(cfg.FROM_ADDRESS.substring(cfg.FROM_ADDRESS.indexOf('@') + 1)).append(">\r\n");
      message.append("MIME-Version: 1.0\r\n");
      message.append("Content-Type: multipart/alternative; boundary=\"").append(boundary).append("\"\r\n\r\n");
      message.append("--").append(boundary).append("\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n");
      message.append(base64Body(text)).append("\r\n");
      message.append("--").append(boundary).append("\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n");
      message.append(base64Body(html)).append("\r\n");
      message.append("--").append(boundary).append("--\r\n.\r\n");
      out.write(message.toString());
      out.flush();
      expect(read(in), 250);

      out.write("QUIT\r\n");
      out.flush();
    } finally {
      socket.close();
    }
  }

  private static String command(BufferedWriter out, BufferedReader in, String line, int expected) throws IOException {
    out.write(line + "\r\n");
    out.flush();
    String reply = read(in);
    expect(reply, expected);
    return reply;
  }

  private static String read(BufferedReader in) throws IOException {
    StringBuilder reply = new StringBuilder();
    String line;
    do {
      line = in.readLine();
      if (line == null) {
        throw new IOException("SMTP connection closed");
      }

      reply.append(line).append('\n');
    } while (line.length() > 3 && line.charAt(3) == '-');

    return reply.toString();
  }

  private static void expect(String reply, int code) throws IOException {
    if (!reply.startsWith(String.valueOf(code))) {
      throw new IOException("Unexpected SMTP reply: " + reply.trim());
    }
  }
}
