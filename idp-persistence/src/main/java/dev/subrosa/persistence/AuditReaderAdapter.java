package dev.subrosa.persistence;

import dev.subrosa.domain.AuditEvent;
import dev.subrosa.domain.AuditReader;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

/** Reads bounded audit pages using parameterized identifier and time filters. */
@Repository
public class AuditReaderAdapter implements AuditReader {
  private final JdbcTemplate jdbc;

  /** Uses the append-only audit table without exposing mutation methods. */
  public AuditReaderAdapter(JdbcTemplate jdbc) {
    this.jdbc = jdbc;
  }

  @Override
  @Transactional(readOnly = true)
  public List<Entry> search(
      String actor, AuditEvent.Type type, Instant from, Instant until, Long before) {
    if ((actor != null && actor.length() > 256)
        || (before != null && before <= 0)
        || (from != null && until != null && !from.isBefore(until))) {
      throw new IllegalArgumentException("Invalid audit filters");
    }
    var sql = new StringBuilder("SELECT id,ts,event_type,actor,target FROM audit_log WHERE 1=1");
    var parameters = new ArrayList<Object>();
    if (actor != null && !actor.isBlank()) {
      sql.append(" AND actor=?");
      parameters.add(actor);
    }
    if (type != null) {
      sql.append(" AND event_type=?");
      parameters.add(type.name());
    }
    if (from != null) {
      sql.append(" AND ts>=?");
      parameters.add(Timestamp.from(from));
    }
    if (until != null) {
      sql.append(" AND ts<?");
      parameters.add(Timestamp.from(until));
    }
    if (before != null) {
      sql.append(" AND id<?");
      parameters.add(before);
    }
    sql.append(" ORDER BY id DESC LIMIT 100");
    return jdbc.query(
        sql.toString(),
        (row, index) ->
            new Entry(
                row.getLong("id"),
                row.getTimestamp("ts").toInstant(),
                row.getString("event_type"),
                row.getString("actor"),
                row.getString("target")),
        parameters.toArray());
  }
}
