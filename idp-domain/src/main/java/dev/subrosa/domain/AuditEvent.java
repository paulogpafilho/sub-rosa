package dev.subrosa.domain;

import java.time.Instant;
import java.util.Objects;

/** A security event containing identifiers only, never request data or credentials. */
public record AuditEvent(Instant occurredAt, Type type, String actor, String target) {
  /** Requires a timestamp, a known event type and bounded, nonempty identifiers. */
  public AuditEvent {
    Objects.requireNonNull(occurredAt);
    Objects.requireNonNull(type);
    if (actor == null
        || actor.isBlank()
        || actor.length() > 256
        || target == null
        || target.isBlank()
        || target.length() > 256) {
      throw new IllegalArgumentException("Audit identifiers must contain 1 to 256 characters");
    }
  }

  /** Supported security transitions; no free-form details can carry credentials. */
  public enum Type {
    /** Bootstrap or an administrator created an identity. */
    USER_CREATED,
    /** An administrator enabled an identity. */
    USER_ENABLED,
    /** An administrator disabled an identity. */
    USER_DISABLED,
    /** An administrator replaced a password without recording its value or hash. */
    USER_PASSWORD_RESET,
    /** Credentials were accepted for an enabled, unlocked identity. */
    LOGIN_SUCCEEDED,
    /** Authentication failed without storing the submitted username or password. */
    LOGIN_FAILED,
    /** An atomic failure transition locked the identity. */
    ACCOUNT_LOCKED,
    /** An authorization code and its refresh family were stored. */
    AUTHORIZATION_CODE_ISSUED,
    /** A token response was assembled within its issuance transaction. */
    TOKEN_ISSUED,
    /** A previously consumed authorization code was presented. */
    AUTHORIZATION_CODE_REUSED,
    /** A previously rotated refresh token was presented. */
    REFRESH_TOKEN_REUSED,
    /** A refresh family transitioned to revoked. */
    REFRESH_FAMILY_REVOKED,
    /** Current access allowed entry to the admin area. */
    ADMIN_ACCESS_GRANTED,
    /** Current access denied entry to the admin area. */
    ADMIN_ACCESS_DENIED
  }
}
