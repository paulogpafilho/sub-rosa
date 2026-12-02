package dev.subrosa.domain;

import java.time.Clock;
import java.time.Duration;
import java.util.Optional;

/** Authenticates identities with generic failures and atomic lockout transitions. */
public final class AuthenticationService {
  private final UserRepository users;
  private final PasswordHasher passwords;
  private final Clock clock;
  private final int threshold;
  private final Duration lockDuration;
  private final AuditLog audit;

  /** Uses the supplied password, identity and clock ports with the configured lockout policy. */
  public AuthenticationService(
      UserRepository users,
      PasswordHasher passwords,
      Clock clock,
      int threshold,
      Duration lockDuration,
      AuditLog audit) {
    if (threshold < 1 || lockDuration.isNegative() || lockDuration.isZero()) {
      throw new IllegalArgumentException("Invalid lockout policy");
    }
    this.users = users;
    this.passwords = passwords;
    this.clock = clock;
    this.threshold = threshold;
    this.lockDuration = lockDuration;
    this.audit = audit;
  }

  /**
   * Verifies credentials and atomically records success or failure without revealing account
   * existence.
   */
  public Optional<User> authenticate(String username, String password) {
    var found =
        username == null || username.length() > 200
            ? Optional.<User>empty()
            : users.findByUsername(username);
    if (found.isEmpty()) {
      passwords.dummyMatch(password);
      record(false, "anonymous");
      return Optional.empty();
    }
    var user = found.orElseThrow();
    boolean matches = passwords.matches(password, user.passwordHash());
    var now = clock.instant();
    if (!user.canAuthenticate(now)) {
      record(false, "user:" + user.id());
      return Optional.empty();
    }
    if (!matches) {
      users.recordFailure(user.id(), now, threshold, lockDuration);
      record(false, "user:" + user.id());
      return Optional.empty();
    }
    boolean accepted = users.recordSuccess(user, now);
    record(accepted, "user:" + user.id());
    return accepted ? Optional.of(user) : Optional.empty();
  }

  private void record(boolean accepted, String subject) {
    audit.append(
        new AuditEvent(
            clock.instant(),
            accepted ? AuditEvent.Type.LOGIN_SUCCEEDED : AuditEvent.Type.LOGIN_FAILED,
            subject,
            subject));
  }
}
