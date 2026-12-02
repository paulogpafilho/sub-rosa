package dev.subrosa.persistence;

import dev.subrosa.domain.AuditEvent;
import dev.subrosa.domain.AuditLog;
import java.sql.Timestamp;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

/** Receives events synchronously and inserts rows in the existing transaction when present. */
@Repository
public class AuditLogAdapter implements AuditLog {
  private final JdbcTemplate jdbc;

  /** Uses the application's transactional data source without a separate event queue. */
  public AuditLogAdapter(JdbcTemplate jdbc) {
    this.jdbc = jdbc;
  }

  @Override
  @Transactional
  public void append(AuditEvent event) {
    jdbc.update(
        "INSERT INTO audit_log (ts, event_type, actor, target) VALUES (?, ?, ?, ?)",
        Timestamp.from(event.occurredAt()),
        event.type().name(),
        event.actor(),
        event.target());
  }
}
