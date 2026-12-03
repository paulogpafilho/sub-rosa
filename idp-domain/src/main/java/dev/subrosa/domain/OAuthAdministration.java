package dev.subrosa.domain;

import java.util.List;
import java.util.Optional;

/** Explicit first-party client administration; plaintext secrets are returned only once. */
public interface OAuthAdministration {
  /** Lists safe registration snapshots without hashes. */
  List<OAuthRegistration> clients();

  /** Finds a safe registration snapshot. */
  Optional<OAuthRegistration> find(String clientId);

  /** Saves and audits a registration; returns a new secret only when one was generated. */
  String save(OAuthRegistration registration, String actor);

  /** Replaces and audits a confidential client's secret at the supplied optimistic version. */
  String regenerate(String clientId, long version, String actor);

  /** Deletes and audits a registration and its outstanding grants at the supplied version. */
  void delete(String clientId, long version, String actor);
}
