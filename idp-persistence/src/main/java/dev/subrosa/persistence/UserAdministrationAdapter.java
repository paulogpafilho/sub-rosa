package dev.subrosa.persistence;

import dev.subrosa.domain.AuditEvent;
import dev.subrosa.domain.AuditLog;
import dev.subrosa.domain.ManagedUser;
import dev.subrosa.domain.User;
import dev.subrosa.domain.UserAdministration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

/** Applies version-checked user administration and audit writes in one database transaction. */
@Repository
@Transactional
public class UserAdministrationAdapter implements UserAdministration {
  private static final RowMapper<ManagedUser> MAPPER =
      (row, index) ->
          new ManagedUser(
              row.getObject("id", UUID.class),
              row.getString("username"),
              row.getString("email"),
              row.getBoolean("enabled"),
              row.getLong("version"));
  private final JdbcTemplate jdbc;
  private final JpaUserRepository users;
  private final AuditLog audit;

  /** Shares the existing identity database and synchronous audit port. */
  public UserAdministrationAdapter(JdbcTemplate jdbc, JpaUserRepository users, AuditLog audit) {
    this.jdbc = jdbc;
    this.users = users;
    this.audit = audit;
  }

  @Override
  @Transactional(readOnly = true)
  public List<ManagedUser> list() {
    return jdbc.query(
        "SELECT id, username, email, enabled, version FROM users ORDER BY username, id", MAPPER);
  }

  @Override
  @Transactional(readOnly = true)
  public Optional<ManagedUser> find(UUID id) {
    return jdbc
        .query("SELECT id, username, email, enabled, version FROM users WHERE id = ?", MAPPER, id)
        .stream()
        .findFirst();
  }

  @Override
  public void create(User user, String actor) {
    users.saveAndFlush(UserMapper.toEntity(user));
    audit.append(
        new AuditEvent(user.createdAt(), AuditEvent.Type.USER_CREATED, actor, "user:" + user.id()));
  }

  @Override
  public boolean setEnabled(UUID id, long version, boolean enabled, String actor, Instant now) {
    if (jdbc.update(
            "UPDATE users SET enabled = ?, version = version + 1 WHERE id = ? AND version = ?",
            enabled,
            id,
            version)
        == 0) {
      return false;
    }
    audit.append(
        new AuditEvent(
            now,
            enabled ? AuditEvent.Type.USER_ENABLED : AuditEvent.Type.USER_DISABLED,
            actor,
            "user:" + id));
    return true;
  }

  @Override
  public boolean resetPassword(
      UUID id, long version, String passwordHash, String actor, Instant now) {
    if (passwordHash == null || passwordHash.isBlank()) {
      throw new IllegalArgumentException("A password hash is required");
    }
    if (jdbc.update(
            """
        UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = NULL,
          version = version + 1 WHERE id = ? AND version = ?
        """,
            passwordHash,
            id,
            version)
        == 0) {
      return false;
    }
    audit.append(new AuditEvent(now, AuditEvent.Type.USER_PASSWORD_RESET, actor, "user:" + id));
    return true;
  }
}
