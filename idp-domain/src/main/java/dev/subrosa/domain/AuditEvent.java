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
    /** An administrator created a membership group. */
    GROUP_CREATED,
    /** An administrator edited a membership group. */
    GROUP_UPDATED,
    /** An administrator deleted a group and its dependent access. */
    GROUP_DELETED,
    /** An administrator added a user to a group. */
    GROUP_MEMBER_ADDED,
    /** An administrator removed a user from a group. */
    GROUP_MEMBER_REMOVED,
    /** An administrator created an application. */
    APPLICATION_CREATED,
    /** An administrator edited an application. */
    APPLICATION_UPDATED,
    /** An administrator deleted an application and its dependent access and registrations. */
    APPLICATION_DELETED,
    /** An administrator created a role. */
    ROLE_CREATED,
    /** An administrator edited a role or its entitlements. */
    ROLE_UPDATED,
    /** An administrator deleted a role and its dependent assignments. */
    ROLE_DELETED,
    /** An administrator assigned a role to a user or group. */
    ROLE_ASSIGNED,
    /** An administrator revoked a role from a user or group. */
    ROLE_REVOKED,
    /** An administrator registered a trusted first-party client. */
    CLIENT_CREATED,
    /** An administrator edited a trusted first-party client. */
    CLIENT_UPDATED,
    /** An administrator deleted a client and its outstanding grants. */
    CLIENT_DELETED,
    /** An administrator replaced a client secret without recording its value or hash. */
    CLIENT_SECRET_REGENERATED,
    /** An administrator registered a SAML service provider. */
    SAML_SP_CREATED,
    /** An administrator edited a SAML service provider. */
    SAML_SP_UPDATED,
    /** An administrator deleted a SAML service provider. */
    SAML_SP_DELETED,
    /** A signed SAML success response was assembled without recording its assertion. */
    SAML_RESPONSE_ISSUED,
    /** A trusted request received a signed SAML failure status. */
    SAML_RESPONSE_DENIED,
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
