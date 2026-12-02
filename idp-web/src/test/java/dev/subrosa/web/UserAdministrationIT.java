package dev.subrosa.web;

import static org.assertj.core.api.Assertions.assertThat;

import dev.subrosa.domain.PasswordHasher;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

@Testcontainers
@ActiveProfiles("dev")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class UserAdministrationIT {
  private static final String PASSWORD = "user-administration-test-password";
  private static final UUID ROLE = UUID.fromString("00000000-0000-0000-0000-000000000002");
  private static final Pattern CSRF = Pattern.compile("name=\"_csrf\"[^>]*value=\"([^\"]+)\"");

  @Container static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:16");

  @DynamicPropertySource
  static void properties(DynamicPropertyRegistry registry) {
    registry.add("IDP_DB_URL", POSTGRES::getJdbcUrl);
    registry.add("IDP_KEY_ENCRYPTION_SECRET", () -> "a1".repeat(32));
    registry.add("DB_USER", POSTGRES::getUsername);
    registry.add("DB_PASSWORD", POSTGRES::getPassword);
    registry.add("IDP_ISSUER", () -> "http://idp.localtest.me:9000");
    registry.add("IDP_ADMIN_USER", () -> "admin");
    registry.add("IDP_ADMIN_PASSWORD", () -> PASSWORD);
    registry.add("IDP_BCRYPT_COST", () -> "10");
    registry.add("IDP_IP_ATTEMPTS", () -> "200");
  }

  @LocalServerPort int port;
  @Autowired JdbcTemplate jdbc;
  @Autowired PasswordHasher passwords;
  UUID actor;

  @BeforeEach
  void prepare() {
    jdbc.update("DELETE FROM user_roles");
    jdbc.update("DELETE FROM users WHERE username <> 'admin'");
    jdbc.update("UPDATE users SET enabled = true, failed_attempts = 0, locked_until = NULL");
    actor = jdbc.queryForObject("SELECT id FROM users WHERE username = 'admin'", UUID.class);
    jdbc.update("INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)", actor, ROLE);
  }

  @Test
  void createsIdentityWithoutGrantAndRendersSafeUserPages() throws Exception {
    try (var browser = admin()) {
      assertThat(browser.get("/admin").statusCode()).isEqualTo(200);
      var response = browser.create("<operator>", "operator@example.test", "fresh-password");
      assertThat(response.statusCode()).isEqualTo(302);
      var id = user("<operator>");
      var hash = hash(id);
      assertThat(passwords.matches("fresh-password", hash)).isTrue();
      assertThat(
              jdbc.queryForObject(
                  "SELECT count(*) FROM user_roles WHERE user_id = ?", Integer.class, id))
          .isZero();
      var list = browser.get("/admin/users");
      assertThat(list.statusCode()).isEqualTo(200);
      assertThat(list.body()).contains("&lt;operator&gt;").doesNotContain(hash, "fresh-password");
      var edit = browser.get("/admin/users/" + id);
      assertThat(edit.statusCode()).isEqualTo(200);
      assertThat(edit.body()).contains("name=\"version\"", "name=\"_csrf\"").doesNotContain(hash);
      assertEvent("USER_CREATED", id);
    }
  }

  @Test
  void validatesCreationWithoutEchoingPasswordsOrMutatingUsers() throws Exception {
    try (var browser = admin()) {
      for (var fields :
          new String[][] {
            {" ", "", "valid-password"},
            {"a".repeat(201), "", "valid-password"},
            {"new-user", "bad-email", "valid-password"},
            {"new-user", "a".repeat(321), "valid-password"},
            {"new-user", "", ""},
            {"new-user", "", "é".repeat(37)},
            {"admin", "", "duplicate-password"}
          }) {
        var response = browser.create(fields[0], fields[1], fields[2]);
        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.body()).contains("role=\"alert\"");
        if (!fields[2].isEmpty()) {
          assertThat(response.body()).doesNotContain(fields[2]);
        }
      }
      assertThat(jdbc.queryForObject("SELECT count(*) FROM users", Integer.class)).isEqualTo(1);
    }
  }

  @Test
  void requiresCurrentAdminAuthorityAndCsrfForEveryMutation() throws Exception {
    try (var browser = new Browser()) {
      assertThat(browser.get("/admin/users").statusCode()).isEqualTo(302);
      browser.login("admin", PASSWORD);
      for (var path :
          new String[] {
            "/admin/users",
            "/admin/users/" + actor + "/enabled",
            "/admin/users/" + actor + "/password"
          }) {
        assertThat(browser.post(path, "").statusCode()).isEqualTo(403);
      }
      var csrf = token(browser.get("/admin/users/new"));
      jdbc.update("DELETE FROM user_roles WHERE user_id = ?", actor);
      assertThat(browser.get("/admin/users").statusCode()).isEqualTo(403);
      for (var path :
          new String[] {
            "/admin/users",
            "/admin/users/" + actor + "/enabled",
            "/admin/users/" + actor + "/password"
          }) {
        assertThat(browser.post(path, "_csrf=" + encode(csrf)).statusCode()).isEqualTo(403);
      }
    }
  }

  @Test
  void enableDisableAndResetRejectStaleFormsAndPreserveOtherState() throws Exception {
    try (var browser = admin()) {
      assertThat(browser.create("operator", "", "old-password").statusCode()).isEqualTo(302);
      var id = user("operator");
      var path = "/admin/users/" + id;
      var csrf = token(browser.get(path));
      assertThat(browser.submit(path + "/enabled", csrf, "version=0&enabled=false").statusCode())
          .isEqualTo(302);
      assertThat(browser.submit(path + "/enabled", csrf, "version=0&enabled=true").statusCode())
          .isEqualTo(409);
      assertThat(
              browser
                  .submit(path + "/password", csrf, "version=0&password=stale-password")
                  .statusCode())
          .isEqualTo(409);
      assertThat(passwords.matches("old-password", hash(id))).isTrue();
      assertThat(browser.submit(path + "/enabled", csrf, "version=1&enabled=true").statusCode())
          .isEqualTo(302);
      jdbc.update(
          "UPDATE users SET failed_attempts = 5, locked_until = now() + interval '15 minutes'"
              + " WHERE id = ?",
          id);
      var reset = browser.submit(path + "/password", csrf, "version=2&password=new-password");
      assertThat(reset.statusCode()).isEqualTo(302);
      assertThat(reset.body()).doesNotContain("new-password");
      assertThat(passwords.matches("new-password", hash(id))).isTrue();
      assertThat(
              jdbc.queryForObject(
                  "SELECT failed_attempts FROM users WHERE id = ?", Integer.class, id))
          .isZero();
      assertThat(
              jdbc.queryForObject("SELECT locked_until FROM users WHERE id = ?", Object.class, id))
          .isNull();
      assertThat(jdbc.queryForObject("SELECT version FROM users WHERE id = ?", Long.class, id))
          .isEqualTo(3);
      assertThat(
              jdbc.queryForList(
                  "SELECT event_type FROM audit_log WHERE target = ?"
                      + " AND event_type <> 'ADMIN_ACCESS_GRANTED' ORDER BY id",
                  String.class,
                  "user:" + id))
          .containsExactly("USER_CREATED", "USER_DISABLED", "USER_ENABLED", "USER_PASSWORD_RESET");
      try (var operator = new Browser()) {
        operator.login("operator", "new-password");
        assertThat(operator.get("/").statusCode()).isEqualTo(200);
      }
    }
  }

  @Test
  void validatesMutationVersionsAndPasswordsWithoutChanges() throws Exception {
    try (var browser = admin()) {
      assertThat(browser.create("operator", "", "old-password").statusCode()).isEqualTo(302);
      var id = user("operator");
      var path = "/admin/users/" + id;
      var csrf = token(browser.get(path));
      for (var fields :
          new String[] {
            "password=",
            "version=-1&password=x",
            "version=0&password=" + encode("é".repeat(37)),
            "version=oops&password=x"
          }) {
        var response = browser.submit(path + "/password", csrf, fields);
        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.body()).contains("role=\"alert\"").doesNotContain("é".repeat(37));
      }
      assertThat(browser.submit(path + "/enabled", csrf, "version=0").statusCode()).isEqualTo(400);
      assertThat(passwords.matches("old-password", hash(id))).isTrue();
      assertThat(jdbc.queryForObject("SELECT version FROM users WHERE id = ?", Long.class, id))
          .isZero();
      assertThat(browser.get("/admin/users/" + UUID.randomUUID()).statusCode()).isEqualTo(404);
    }
  }

  @Test
  void auditFailureRollsBackUserMutation() throws Exception {
    try (var browser = admin()) {
      assertThat(browser.create("operator", "", "old-password").statusCode()).isEqualTo(302);
      var id = user("operator");
      var path = "/admin/users/" + id;
      var csrf = token(browser.get(path));
      jdbc.execute(
          """
          CREATE FUNCTION fail_user_audit() RETURNS trigger LANGUAGE plpgsql AS $$
          BEGIN
            IF NEW.event_type IN ('USER_CREATED', 'USER_DISABLED', 'USER_PASSWORD_RESET') THEN
              RAISE EXCEPTION 'test audit failure';
            END IF;
            RETURN NEW;
          END $$
          """);
      jdbc.execute(
          "CREATE TRIGGER fail_user_audit BEFORE INSERT ON audit_log"
              + " FOR EACH ROW EXECUTE FUNCTION fail_user_audit()");
      try {
        assertThat(browser.create("rolled-back", "", "fresh-password").statusCode()).isEqualTo(500);
        assertThat(browser.submit(path + "/enabled", csrf, "version=0&enabled=false").statusCode())
            .isEqualTo(500);
        assertThat(
                browser
                    .submit(path + "/password", csrf, "version=0&password=new-password")
                    .statusCode())
            .isEqualTo(500);
        assertThat(
                jdbc.queryForObject(
                    "SELECT count(*) FROM users WHERE username = 'rolled-back'", Integer.class))
            .isZero();
        assertThat(jdbc.queryForObject("SELECT enabled FROM users WHERE id = ?", Boolean.class, id))
            .isTrue();
        assertThat(jdbc.queryForObject("SELECT version FROM users WHERE id = ?", Long.class, id))
            .isZero();
        assertThat(passwords.matches("old-password", hash(id))).isTrue();
      } finally {
        jdbc.execute("DROP TRIGGER fail_user_audit ON audit_log");
        jdbc.execute("DROP FUNCTION fail_user_audit()");
      }
    }
  }

  private Browser admin() throws Exception {
    var browser = new Browser();
    browser.login("admin", PASSWORD);
    return browser;
  }

  private UUID user(String username) {
    return jdbc.queryForObject("SELECT id FROM users WHERE username = ?", UUID.class, username);
  }

  private String hash(UUID id) {
    return jdbc.queryForObject("SELECT password_hash FROM users WHERE id = ?", String.class, id);
  }

  private void assertEvent(String type, UUID id) {
    assertThat(
            jdbc.queryForList(
                "SELECT actor FROM audit_log WHERE event_type = ? AND target = ?",
                String.class,
                type,
                "user:" + id))
        .containsExactly("user:" + actor);
  }

  private static String token(HttpResponse<String> response) {
    var matcher = CSRF.matcher(response.body());
    assertThat(matcher.find()).isTrue();
    return matcher.group(1);
  }

  private static String encode(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8);
  }

  private final class Browser implements AutoCloseable {
    final HttpClient client =
        HttpClient.newBuilder()
            .cookieHandler(new CookieManager(null, CookiePolicy.ACCEPT_ALL))
            .build();

    HttpResponse<String> get(String path) throws Exception {
      return client.send(
          HttpRequest.newBuilder(URI.create("http://localhost:" + port + path)).GET().build(),
          HttpResponse.BodyHandlers.ofString());
    }

    HttpResponse<String> post(String path, String body) throws Exception {
      return client.send(
          HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
              .header("Content-Type", "application/x-www-form-urlencoded")
              .POST(HttpRequest.BodyPublishers.ofString(body))
              .build(),
          HttpResponse.BodyHandlers.ofString());
    }

    HttpResponse<String> submit(String path, String csrf, String fields) throws Exception {
      return post(path, fields + "&_csrf=" + encode(csrf));
    }

    HttpResponse<String> create(String username, String email, String password) throws Exception {
      return submit(
          "/admin/users",
          token(get("/admin/users/new")),
          "username="
              + encode(username)
              + "&email="
              + encode(email)
              + "&password="
              + encode(password));
    }

    void login(String username, String password) throws Exception {
      assertThat(
              submit(
                      "/login",
                      token(get("/login")),
                      "username=" + encode(username) + "&password=" + encode(password))
                  .statusCode())
          .isEqualTo(302);
    }

    @Override
    public void close() {
      client.close();
    }
  }
}
