package dev.subrosa.domain;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Administrative identity operations; each mutation and its audit event commit together. */
public interface UserAdministration {
  /** Lists credential-free snapshots in username order. */
  List<ManagedUser> list();

  /** Finds a credential-free snapshot with the version required for editing. */
  Optional<ManagedUser> find(UUID id);

  /** Creates an identity without assigning any access and records its actor. */
  void create(User user, String actor);

  /** Changes status only at the supplied version; returns false for stale or missing users. */
  boolean setEnabled(UUID id, long version, boolean enabled, String actor, Instant now);

  /** Replaces a hash and clears lockout only at the supplied version, preserving enabled status. */
  boolean resetPassword(UUID id, long version, String passwordHash, String actor, Instant now);
}
