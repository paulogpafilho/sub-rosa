package dev.subrosa.domain;

import java.time.Duration;
import java.util.Set;
import java.util.UUID;

/** Credential-free, validated OAuth registration for console forms and lists. */
public record OAuthRegistration(
    String clientId,
    UUID applicationId,
    OAuthClient.AuthMethod authMethod,
    Set<String> grants,
    Set<String> scopes,
    Set<String> redirectUris,
    long accessSeconds,
    long refreshSeconds,
    Long version) {
  /** Uses the same registration rules as the protocol without exposing the stored secret hash. */
  public OAuthRegistration {
    grants = Set.copyOf(grants);
    scopes = Set.copyOf(scopes);
    redirectUris = Set.copyOf(redirectUris);
    new OAuthClient(
        clientId,
        applicationId,
        authMethod == OAuthClient.AuthMethod.NONE ? null : "0".repeat(64),
        authMethod,
        grants,
        scopes,
        redirectUris,
        Duration.ofSeconds(accessSeconds),
        Duration.ofSeconds(refreshSeconds),
        version);
    if (version != null && version < 0) {
      throw new IllegalArgumentException("Invalid version");
    }
  }
}
