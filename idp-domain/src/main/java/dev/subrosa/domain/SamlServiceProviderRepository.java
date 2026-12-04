package dev.subrosa.domain;

import java.util.Optional;

/** Loads explicit SAML trust registrations for protocol requests. */
public interface SamlServiceProviderRepository {
  /** Finds an exact entity ID; no metadata discovery or remote lookup is permitted. */
  Optional<SamlServiceProvider> findByEntityId(String entityId);
}
