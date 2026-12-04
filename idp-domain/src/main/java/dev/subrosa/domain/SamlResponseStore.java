package dev.subrosa.domain;

import java.time.Instant;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Serializes SAML response issuance across instances and binds audit writes to replay protection.
 */
public interface SamlResponseStore {
  /** Claims a request once and executes response creation in the same transaction. */
  <T> T once(UUID provider, String requestId, Instant expiresAt, Supplier<T> response);

  /** Signals a previously claimed request without a persistence-specific exception. */
  final class ReplayedRequest extends RuntimeException {
    /** Contains no raw request or response data. */
    public ReplayedRequest() {
      super("SAML request already used");
    }
  }
}
