package dev.subrosa.persistence;

import dev.subrosa.domain.AuditEvent;
import dev.subrosa.domain.AuditLog;
import dev.subrosa.domain.OAuthAdministration;
import dev.subrosa.domain.OAuthClient;
import dev.subrosa.domain.OAuthRegistration;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Base64;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

/** Persists safe first-party registrations and hashes fresh 256-bit secrets before storage. */
@Repository
@Transactional
public class OAuthAdministrationAdapter implements OAuthAdministration {
  private final JdbcTemplate jdbc;
  private final AuditLog audit;
  private final Clock clock;
  private final SecureRandom random = new SecureRandom();

  /** Shares the issuance database and synchronous audit sink. */
  public OAuthAdministrationAdapter(JdbcTemplate jdbc, AuditLog audit, Clock clock) {
    this.jdbc = jdbc;
    this.audit = audit;
    this.clock = clock;
  }

  @Override
  @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
  public List<OAuthRegistration> clients() {
    return jdbc
        .queryForList("SELECT client_id FROM oauth_clients ORDER BY client_id", String.class)
        .stream()
        .map(id -> find(id).orElseThrow())
        .toList();
  }

  @Override
  @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
  public Optional<OAuthRegistration> find(String id) {
    return jdbc
        .query(
            "SELECT client_id,application_id,auth_method,access_token_ttl,refresh_token_ttl,version"
                + " FROM oauth_clients WHERE client_id=?",
            (row, index) ->
                new OAuthRegistration(
                    row.getString("client_id"),
                    row.getObject("application_id", java.util.UUID.class),
                    OAuthClient.AuthMethod.valueOf(row.getString("auth_method")),
                    values("SELECT grant_type FROM oauth_client_grants WHERE client_id=?", id),
                    values("SELECT scope FROM oauth_client_scopes WHERE client_id=?", id),
                    values("SELECT uri FROM oauth_client_redirect_uris WHERE client_id=?", id),
                    row.getLong("access_token_ttl"),
                    row.getLong("refresh_token_ttl"),
                    row.getLong("version")),
            id)
        .stream()
        .findFirst();
  }

  @Override
  public String save(OAuthRegistration value, String actor) {
    String oldHash = null;
    if (value.version() != null) {
      var rows =
          jdbc.queryForList(
              "SELECT secret_hash FROM oauth_clients WHERE client_id=? AND version=? FOR UPDATE",
              value.clientId(),
              value.version());
      changed(rows.size());
      oldHash = (String) rows.getFirst().get("secret_hash");
    }
    String secret =
        value.authMethod() != OAuthClient.AuthMethod.NONE && oldHash == null ? secret() : null;
    String hash =
        value.authMethod() == OAuthClient.AuthMethod.NONE
            ? null
            : secret == null ? oldHash : hash(secret);
    if (value.version() == null) {
      jdbc.update(
          "INSERT INTO oauth_clients"
              + " (client_id,application_id,secret_hash,auth_method,"
              + "access_token_ttl,refresh_token_ttl)"
              + " VALUES (?,?,?,?,?,?)",
          value.clientId(),
          value.applicationId(),
          hash,
          value.authMethod().name(),
          value.accessSeconds(),
          value.refreshSeconds());
    } else {
      changed(
          jdbc.update(
              "UPDATE oauth_clients SET application_id=?,secret_hash=?,auth_method=?,"
                  + "access_token_ttl=?,refresh_token_ttl=?,version=version+1"
                  + " WHERE client_id=? AND version=?",
              value.applicationId(),
              hash,
              value.authMethod().name(),
              value.accessSeconds(),
              value.refreshSeconds(),
              value.clientId(),
              value.version()));
    }
    jdbc.update("DELETE FROM oauth_client_grants WHERE client_id=?", value.clientId());
    jdbc.update("DELETE FROM oauth_client_scopes WHERE client_id=?", value.clientId());
    jdbc.update("DELETE FROM oauth_client_redirect_uris WHERE client_id=?", value.clientId());
    value
        .grants()
        .forEach(
            grant ->
                jdbc.update(
                    "INSERT INTO oauth_client_grants VALUES (?,?)", value.clientId(), grant));
    value
        .scopes()
        .forEach(
            scope ->
                jdbc.update(
                    "INSERT INTO oauth_client_scopes VALUES (?,?)", value.clientId(), scope));
    value
        .redirectUris()
        .forEach(
            uri ->
                jdbc.update(
                    "INSERT INTO oauth_client_redirect_uris VALUES (?,?)", value.clientId(), uri));
    event(
        value.version() == null ? AuditEvent.Type.CLIENT_CREATED : AuditEvent.Type.CLIENT_UPDATED,
        actor,
        value.clientId());
    return secret;
  }

  @Override
  public String regenerate(String clientId, long version, String actor) {
    var current = find(clientId).orElseThrow(() -> new IllegalArgumentException("Unknown client"));
    if (current.authMethod() == OAuthClient.AuthMethod.NONE) {
      throw new IllegalArgumentException("Public clients do not have secrets");
    }
    var secret = secret();
    changed(
        jdbc.update(
            "UPDATE oauth_clients SET secret_hash=?,version=version+1"
                + " WHERE client_id=? AND version=?",
            hash(secret),
            clientId,
            version));
    event(AuditEvent.Type.CLIENT_SECRET_REGENERATED, actor, clientId);
    return secret;
  }

  @Override
  public void delete(String clientId, long version, String actor) {
    changed(
        jdbc.update(
            "DELETE FROM oauth_clients WHERE client_id=? AND version=?", clientId, version));
    event(AuditEvent.Type.CLIENT_DELETED, actor, clientId);
  }

  private Set<String> values(String sql, String id) {
    return new HashSet<>(jdbc.queryForList(sql, String.class, id));
  }

  private String secret() {
    byte[] bytes = new byte[32];
    random.nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  private static String hash(String secret) {
    try {
      return HexFormat.of()
          .formatHex(
              MessageDigest.getInstance("SHA-256")
                  .digest(secret.getBytes(StandardCharsets.US_ASCII)));
    } catch (NoSuchAlgorithmException exception) {
      throw new IllegalStateException("SHA-256 unavailable", exception);
    }
  }

  private static void changed(int rows) {
    if (rows != 1) {
      throw new OptimisticLockingFailureException(
          "This client changed. Reload before trying again.");
    }
  }

  private void event(AuditEvent.Type type, String actor, String clientId) {
    audit.append(new AuditEvent(clock.instant(), type, actor, "client:" + clientId));
  }
}
