package net.elytrium.limboauth.mail;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;

/**
 * A one time numeric code with an expiration time and a limited amount of tries.
 */
public final class CodeChallenge {

  private static final SecureRandom RANDOM = new SecureRandom();
  private static final int TRIES = 5;

  private String code;
  private long expires;
  private int attempts;
  private long lastIssued;

  public enum Result {
    OK,
    WRONG,
    EXPIRED
  }

  public synchronized boolean isActive() {
    return this.code != null && System.currentTimeMillis() <= this.expires;
  }

  public synchronized boolean isOnCooldown(int seconds) {
    return this.isActive() && System.currentTimeMillis() - this.lastIssued < seconds * 1000L;
  }

  public synchronized String issue(int minutes) {
    long now = System.currentTimeMillis();
    this.code = String.format("%06d", RANDOM.nextInt(1_000_000));
    this.expires = now + Math.max(1, minutes) * 60_000L;
    this.attempts = TRIES;
    this.lastIssued = now;
    return this.code;
  }

  public synchronized void clear() {
    this.code = null;
  }

  public synchronized Result check(String input) {
    if (this.code == null || System.currentTimeMillis() > this.expires || this.attempts <= 0) {
      this.code = null;
      return Result.EXPIRED;
    }

    if (MessageDigest.isEqual(this.code.getBytes(StandardCharsets.UTF_8), input.trim().getBytes(StandardCharsets.UTF_8))) {
      this.code = null;
      return Result.OK;
    }

    if (--this.attempts <= 0) {
      this.code = null;
    }

    return Result.WRONG;
  }
}
