package dev.subrosa.web;

import static org.assertj.core.api.Assertions.assertThat;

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
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

@Testcontainers
@ActiveProfiles("dev")
@Import(AdminAuthorizationIT.ProbeConfiguration.class)
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AdminAuthorizationIT {
  private static final UUID APPLICATION = UUID.fromString("00000000-0000-0000-0000-000000000001");
  private static final UUID ROLE = UUID.fromString("00000000-0000-0000-0000-000000000002");
  private static final String PASSWORD = "admin-authorization-test-password";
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
  UUID user;

  @BeforeEach
  void prepare() {
    jdbc.update("DELETE FROM user_roles");
    jdbc.update("DELETE FROM groups");
    jdbc.update("DELETE FROM users WHERE username <> 'admin'");
    jdbc.update("UPDATE users SET enabled = true, failed_attempts = 0, locked_until = NULL");
    user = jdbc.queryForObject("SELECT id FROM users WHERE username = 'admin'", UUID.class);
  }

  @Test
  void auditAdminDecisionsUseSubjectIdentifiers() throws Exception {
    try (var browser = new Browser()) {
      browser.login("admin");
      final long start =
          jdbc.queryForObject("SELECT COALESCE(max(id), 0) FROM audit_log", Long.class);
      assertThat(browser.get("/admin").statusCode()).isEqualTo(403);
      grant(user);
      assertThat(browser.get("/admin").statusCode()).isEqualTo(200);
      assertThat(
              jdbc.queryForList(
                  "SELECT event_type FROM audit_log WHERE id > ? ORDER BY id", String.class, start))
          .containsExactly("ADMIN_ACCESS_DENIED", "ADMIN_ACCESS_GRANTED");
      assertThat(jdbc.queryForList("SELECT actor FROM audit_log WHERE id > ?", String.class, start))
          .containsOnly("user:" + user);
    }
  }

  @Test
  void migrationCreatesBuiltInApplicationAndRoleWithoutGrants() {
    assertThat(
            jdbc.queryForList(
                "SELECT r.name FROM roles r JOIN applications a ON a.id = r.application_id"
                    + " WHERE a.id = ? AND r.id = ? AND a.audience = 'urn:subrosa:idp'",
                String.class,
                APPLICATION,
                ROLE))
        .containsExactly("IDP_ADMIN");
    assertThat(jdbc.queryForObject("SELECT count(*) FROM user_roles", Integer.class)).isZero();
    assertThat(jdbc.queryForObject("SELECT count(*) FROM group_roles", Integer.class)).isZero();
  }

  @Test
  void anonymousAndUngrantedBootstrapAccountCannotEnterAdminArea() throws Exception {
    try (var browser = new Browser()) {
      assertThat(browser.get("/admin").statusCode()).isEqualTo(302);
      browser.login("admin");
      assertThat(browser.get("/admin").statusCode()).isEqualTo(403);
      assertThat(browser.get("/admin/probe").statusCode()).isEqualTo(403);
    }
  }

  @Test
  void directGrantAndRevocationAreRecheckedInTheExistingSession() throws Exception {
    try (var browser = new Browser()) {
      browser.login("admin");
      grant(user);
      assertThat(browser.get("/admin").statusCode()).isEqualTo(200);
      assertThat(browser.get("/admin/probe").statusCode()).isEqualTo(200);
      assertThat(browser.get("/unimplemented").statusCode()).isEqualTo(403);
      jdbc.update("DELETE FROM user_roles WHERE user_id = ?", user);
      assertThat(browser.get("/admin").statusCode()).isEqualTo(403);
    }
  }

  @Test
  void ordinaryUsernameCanReceiveAdminViaGroupAndLoseItWithMembership() throws Exception {
    var ordinary = UUID.randomUUID();
    jdbc.update(
        "INSERT INTO users (id, username, password_hash, enabled, created_at)"
            + " SELECT ?, 'operator', password_hash, true, created_at FROM users WHERE id = ?",
        ordinary,
        user);
    var group = UUID.randomUUID();
    jdbc.update("INSERT INTO groups (id, name) VALUES (?, 'Administrators')", group);
    jdbc.update("INSERT INTO user_groups (user_id, group_id) VALUES (?, ?)", ordinary, group);
    jdbc.update("INSERT INTO group_roles (group_id, role_id) VALUES (?, ?)", group, ROLE);
    try (var browser = new Browser()) {
      browser.login("operator");
      assertThat(browser.get("/admin").statusCode()).isEqualTo(200);
      jdbc.update("DELETE FROM user_groups WHERE user_id = ?", ordinary);
      assertThat(browser.get("/admin").statusCode()).isEqualTo(403);
    }
  }

  @Test
  void sameRoleNameInAnotherApplicationDoesNotAuthorize() throws Exception {
    var other = UUID.randomUUID();
    var foreignRole = UUID.randomUUID();
    jdbc.update(
        "INSERT INTO applications (id, name, audience) VALUES (?, ?, ?)",
        other,
        "Other-" + other,
        "urn:other:" + other);
    jdbc.update(
        "INSERT INTO roles (id, application_id, name) VALUES (?, ?, 'IDP_ADMIN')",
        foreignRole,
        other);
    jdbc.update("INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)", user, foreignRole);
    try (var browser = new Browser()) {
      browser.login("admin");
      assertThat(browser.get("/admin").statusCode()).isEqualTo(403);
    }
  }

  @Test
  void disabledOrDeletedUserLosesAdminAccessInTheExistingSession() throws Exception {
    grant(user);
    try (var browser = new Browser()) {
      browser.login("admin");
      assertThat(browser.get("/admin").statusCode()).isEqualTo(200);
      jdbc.update("UPDATE users SET enabled = false WHERE id = ?", user);
      assertThat(browser.get("/admin").statusCode()).isEqualTo(403);
      jdbc.update("UPDATE users SET enabled = true WHERE id = ?", user);
      assertThat(browser.get("/admin").statusCode()).isEqualTo(200);
      // Keep the bootstrap fixture while making the authenticated subject unavailable.
      jdbc.update("DELETE FROM user_roles WHERE user_id = ?", user);
      jdbc.update("UPDATE users SET id = ? WHERE id = ?", UUID.randomUUID(), user);
      assertThat(browser.get("/admin").statusCode()).isEqualTo(403);
    }
  }

  @Test
  void adminPostsStillRequireCsrf() throws Exception {
    grant(user);
    try (var browser = new Browser()) {
      browser.login("admin");
      assertThat(browser.post("/admin/probe", "").statusCode()).isEqualTo(403);
      var csrf = token(browser.get("/"));
      assertThat(browser.post("/admin/probe", "_csrf=" + encode(csrf)).statusCode()).isEqualTo(200);
    }
  }

  private void grant(UUID subject) {
    jdbc.update("INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)", subject, ROLE);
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

    void login(String username) throws Exception {
      var csrf = token(get("/login"));
      assertThat(
              post(
                      "/login",
                      "username=" + username + "&password=" + PASSWORD + "&_csrf=" + encode(csrf))
                  .statusCode())
          .isEqualTo(302);
    }

    @Override
    public void close() {
      client.close();
    }
  }

  @TestConfiguration(proxyBeanMethods = false)
  @RestController
  static class ProbeConfiguration {
    @GetMapping({"/admin", "/admin/probe"})
    String get() {
      return "Authorized";
    }

    @PostMapping("/admin/probe")
    String post() {
      return "Authorized";
    }
  }
}
