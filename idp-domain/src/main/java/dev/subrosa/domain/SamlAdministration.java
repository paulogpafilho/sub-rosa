package dev.subrosa.domain;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Administrative persistence of SAML registrations with synchronous audit writes. */
public interface SamlAdministration {
  /** Lists registered service providers. */
  List<SamlServiceProvider> providers();

  /** Finds a provider and its optimistic version. */
  Optional<SamlServiceProvider> find(UUID id);

  /** Creates or edits a provider, checking its last read version. */
  void save(SamlServiceProvider provider, String actor);

  /** Deletes a provider at the supplied version. */
  void delete(UUID id, long version, String actor);
}
