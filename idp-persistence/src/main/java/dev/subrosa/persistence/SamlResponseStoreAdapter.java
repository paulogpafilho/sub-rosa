package dev.subrosa.persistence;

import dev.subrosa.domain.SamlResponseStore;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.UUID;
import java.util.function.Supplier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

/** Uses a database uniqueness constraint for atomic, cross-instance SAML replay protection. */
@Repository
@Transactional
public class SamlResponseStoreAdapter implements SamlResponseStore {
  private final JdbcTemplate jdbc;
  private final Clock clock;

  /** Shares the response transaction with synchronous audit writes. */
  public SamlResponseStoreAdapter(JdbcTemplate jdbc, Clock clock) {
    this.jdbc = jdbc;
    this.clock = clock;
  }

  @Override
  public <T> T once(UUID provider, String requestId, Instant expiresAt, Supplier<T> response) {
    if (requestId == null || requestId.length() > 200 || !expiresAt.isAfter(clock.instant())) {
      throw new IllegalArgumentException("Invalid replay claim");
    }
    jdbc.update("DELETE FROM saml_requests WHERE expires_at<=?", Timestamp.from(clock.instant()));
    int inserted =
        jdbc.update(
            "INSERT INTO saml_requests(provider_id,request_id,expires_at) VALUES (?,?,?)"
                + " ON CONFLICT DO NOTHING",
            provider,
            requestId,
            Timestamp.from(expiresAt));
    if (inserted != 1) {
      throw new ReplayedRequest();
    }
    return response.get();
  }
}
