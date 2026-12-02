package dev.subrosa.domain;

/** Synchronously receives domain events for append-only persistence. */
@FunctionalInterface
public interface AuditLog {
  /** Appends in the caller's transaction, propagating failures to prevent unaudited issuance. */
  void append(AuditEvent event);
}
