package dev.subrosa.persistence;

import dev.subrosa.domain.AuditEvent;
import dev.subrosa.domain.AuditLog;
import dev.subrosa.domain.SamlAdministration;
import dev.subrosa.domain.SamlServiceProvider;
import dev.subrosa.domain.SamlServiceProviderRepository;
import java.time.Clock;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

/** Stores explicit SAML registrations and public certificate material with optimistic versions. */
@Repository
@Transactional
public class SamlAdministrationAdapter
    implements SamlAdministration, SamlServiceProviderRepository {
  private final JdbcTemplate jdbc;
  private final AuditLog audit;
  private final Clock clock;

  /** Uses the shared transactional database and audit sink. */
  public SamlAdministrationAdapter(JdbcTemplate jdbc, AuditLog audit, Clock clock) {
    this.jdbc = jdbc;
    this.audit = audit;
    this.clock = clock;
  }

  @Override
  @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
  public List<SamlServiceProvider> providers() {
    return jdbc.queryForList("SELECT id FROM saml_sps ORDER BY entity_id,id", UUID.class).stream()
        .map(id -> find(id).orElseThrow())
        .toList();
  }

  @Override
  @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
  public Optional<SamlServiceProvider> find(UUID id) {
    return jdbc
        .query(
            "SELECT * FROM saml_sps WHERE id=?",
            (row, index) ->
                new SamlServiceProvider(
                    row.getObject("id", UUID.class),
                    row.getObject("application_id", UUID.class),
                    row.getString("entity_id"),
                    row.getString("acs_url"),
                    row.getString("name_id_format"),
                    row.getString("signing_cert_pem"),
                    row.getBoolean("want_authn_requests_signed"),
                    attributes(id),
                    row.getLong("version")),
            id)
        .stream()
        .findFirst();
  }

  @Override
  @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
  public Optional<SamlServiceProvider> findByEntityId(String entityId) {
    return jdbc
        .queryForList("SELECT id FROM saml_sps WHERE entity_id=?", UUID.class, entityId)
        .stream()
        .findFirst()
        .flatMap(this::find);
  }

  @Override
  public void save(SamlServiceProvider value, String actor) {
    if (value.version() == null) {
      jdbc.update(
          "INSERT INTO saml_sps (application_id,entity_id,acs_url,name_id_format,signing_cert_pem,"
              + "want_authn_requests_signed,id) VALUES (?,?,?,?,?,?,?)",
          value.applicationId(),
          value.entityId(),
          value.acsUrl(),
          value.nameIdFormat(),
          value.signingCertificate(),
          value.signedRequests(),
          value.id());
    } else {
      changed(
          jdbc.update(
              "UPDATE saml_sps SET application_id=?,entity_id=?,acs_url=?,name_id_format=?,"
                  + "signing_cert_pem=?,want_authn_requests_signed=?,attribute_mapping='{}',"
                  + "version=version+1 WHERE id=? AND version=?",
              value.applicationId(),
              value.entityId(),
              value.acsUrl(),
              value.nameIdFormat(),
              value.signingCertificate(),
              value.signedRequests(),
              value.id(),
              value.version()));
    }
    value
        .attributes()
        .forEach(
            (claim, attribute) ->
                jdbc.update(
                    "UPDATE saml_sps SET attribute_mapping=attribute_mapping ||"
                        + " jsonb_build_object(CAST(? AS text),CAST(? AS text)) WHERE id=?",
                    claim,
                    attribute,
                    value.id()));
    event(
        value.version() == null ? AuditEvent.Type.SAML_SP_CREATED : AuditEvent.Type.SAML_SP_UPDATED,
        actor,
        value.id());
  }

  @Override
  public void delete(UUID id, long version, String actor) {
    changed(jdbc.update("DELETE FROM saml_sps WHERE id=? AND version=?", id, version));
    event(AuditEvent.Type.SAML_SP_DELETED, actor, id);
  }

  private Map<String, String> attributes(UUID id) {
    Map<String, String> attributes = new HashMap<>();
    jdbc.query(
        "SELECT entry.key,entry.value FROM saml_sps,"
            + " jsonb_each_text(attribute_mapping) entry WHERE id=?",
        row -> {
          attributes.put(row.getString(1), row.getString(2));
        },
        id);
    return attributes;
  }

  private static void changed(int count) {
    if (count != 1) {
      throw new OptimisticLockingFailureException(
          "This provider changed. Reload before trying again.");
    }
  }

  private void event(AuditEvent.Type type, String actor, UUID id) {
    audit.append(new AuditEvent(clock.instant(), type, actor, "saml:" + id));
  }
}
