package dev.subrosa.domain;

import java.time.Instant;
import java.util.List;

/** Bounded, read-only audit history separate from the append-only event sink. */
public interface AuditReader {
  /** An immutable stored event with a stable pagination identifier. */
  record Entry(long id, Instant occurredAt, String type, String actor, String target) {}

  /** Returns at most 100 newest matching events; time bounds are inclusive/exclusive. */
  List<Entry> search(String actor, AuditEvent.Type type, Instant from, Instant until, Long before);
}
