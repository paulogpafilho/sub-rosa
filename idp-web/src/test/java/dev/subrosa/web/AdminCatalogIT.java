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
class AdminCatalogIT {
  private static final String PASSWORD = "catalog-test-password";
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
  @Autowired dev.subrosa.domain.AccessResolver access;
  UUID actor;

  @BeforeEach
  void prepare() {
    jdbc.update("DELETE FROM user_roles");
    jdbc.update("DELETE FROM groups");
    jdbc.update("DELETE FROM applications WHERE name <> 'Sub-Rosa IdP'");
    actor = jdbc.queryForObject("SELECT id FROM users WHERE username = 'admin'", UUID.class);
    jdbc.update("INSERT INTO user_roles VALUES (?, '00000000-0000-0000-0000-000000000002')", actor);
  }

  @Test
  void buildsCompleteAccessScenarioAndRejectsStaleEdits() throws Exception {
    try (var browser = admin()) {
      assertThat(
              browser
                  .save("applications", "name=Invoice&audience=urn:invoice&description=Demo")
                  .statusCode())
          .isEqualTo(302);
      var app = id("applications", "Invoice");
      assertThat(browser.save("groups", "name=Finance").statusCode()).isEqualTo(302);
      var group = id("groups", "Finance");
      assertThat(
              browser
                  .save(
                      "roles",
                      "name=Approver&applicationId=" + app + "&entitlements=invoices:approve")
                  .statusCode())
          .isEqualTo(302);
      var role = id("roles", "Approver");
      for (var path :
          new String[] {
            "/admin/groups/" + group, "/admin/roles/" + role, "/admin/applications/" + app
          }) {
        var page = browser.get(path);
        assertThat(page.statusCode()).isEqualTo(200);
        assertThat(page.body()).contains("name=\"version\"", "name=\"_csrf\"");
      }
      assertThat(
              browser
                  .change(
                      "groups/" + group + "/members", "version=0&userId=" + actor + "&present=true")
                  .statusCode())
          .isEqualTo(302);
      assertThat(
              browser
                  .change(
                      "roles/" + role + "/assignments",
                      "version=0&subjectId=" + group + "&kind=group&present=true")
                  .statusCode())
          .isEqualTo(302);
      assertThat(
              jdbc.queryForObject(
                  "SELECT count(*) FROM group_roles WHERE group_id=? AND role_id=?",
                  Integer.class,
                  group,
                  role))
          .isEqualTo(1);
      var effective = access.resolve(actor, app);
      assertThat(effective.roles()).containsExactly("Approver");
      assertThat(effective.entitlements())
          .containsExactly(new dev.subrosa.domain.Entitlement("invoices:approve"));
      assertThat(effective.groups()).containsExactly("Finance");
      assertThat(browser.change("groups/" + group, "version=0&name=Stale").statusCode())
          .isEqualTo(409);
      assertThat(browser.change("groups/" + group, "version=1&name=Finance2").statusCode())
          .isEqualTo(302);
      assertThat(
              browser
                  .change(
                      "roles/" + role,
                      "version=1&name=Approver&applicationId="
                          + app
                          + "&entitlements=invoices:read")
                  .statusCode())
          .isEqualTo(302);
      assertThat(
              jdbc.queryForList(
                  "SELECT entitlement FROM role_entitlements WHERE role_id=?", String.class, role))
          .containsExactly("invoices:read");
      var audit =
          browser.get("/admin/audit?actor=" + encode("user:" + actor) + "&type=ROLE_ASSIGNED");
      assertThat(audit.statusCode()).isEqualTo(200);
      assertThat(audit.body().split("<tbody>")[1])
          .contains("ROLE_ASSIGNED", "role:" + role)
          .doesNotContain("GROUP_CREATED");
      assertThat(browser.get("/admin/audit?from=2099-01-01&to=2099-01-02").body())
          .doesNotContain("ROLE_ASSIGNED</td>");
      assertThat(browser.get("/admin/audit?from=bad").statusCode()).isEqualTo(400);
    }
  }

  @Test
  void validatesFormsAndEscapesNames() throws Exception {
    try (var browser = admin()) {
      assertThat(browser.save("groups", "name=%3CFinance%3E").statusCode()).isEqualTo(302);
      assertThat(browser.get("/admin/groups").body()).contains("&lt;Finance&gt;");
      for (var fields : new String[] {"name=", "name=" + "a".repeat(201), "name=%3CFinance%3E"}) {
        assertThat(browser.save("groups", fields).statusCode()).isEqualTo(400);
      }
      assertThat(browser.save("applications", "name=Bad&audience=").statusCode()).isEqualTo(400);
      assertThat(
              browser
                  .save(
                      "roles",
                      "name=Bad&applicationId=" + UUID.randomUUID() + "&entitlements=INVALID!")
                  .statusCode())
          .isEqualTo(400);
      assertThat(browser.get("/admin/groups/" + UUID.randomUUID()).statusCode()).isEqualTo(404);
    }
  }

  @Test
  void generatesClientSecretsOnceAndRotatesWithVersionCheck() throws Exception {
    try (var browser = admin()) {
      browser.save("applications", "name=Invoice&audience=urn:invoice");
      var app = id("applications", "Invoice");
      var fields =
          "clientId=invoice&applicationId="
              + app
              + "&authMethod=CLIENT_SECRET_BASIC&grants=client_credentials&scopes=roles"
              + "&redirectUris=&accessSeconds=600&refreshSeconds=86400";
      var created = browser.save("clients", fields);
      assertThat(created.statusCode()).isEqualTo(200);
      var secret = Pattern.compile("id=\"client-secret\"[^>]*>([^<]+)").matcher(created.body());
      assertThat(secret.find()).isTrue();
      var plaintext = secret.group(1);
      assertThat(plaintext).matches("[A-Za-z0-9_-]{43}");
      assertThat(browser.machineToken(plaintext)).isEqualTo(200);
      var hash =
          jdbc.queryForObject(
              "SELECT secret_hash FROM oauth_clients WHERE client_id='invoice'", String.class);
      assertThat(hash).matches("[a-f0-9]{64}");
      var expectedHash =
          java.util.HexFormat.of()
              .formatHex(
                  java.security.MessageDigest.getInstance("SHA-256")
                      .digest(plaintext.getBytes(StandardCharsets.US_ASCII)));
      assertThat(hash.equals(expectedHash)).isTrue();
      assertThat(browser.get("/admin/clients/invoice").body()).doesNotContain(plaintext, hash);
      assertThat(created.headers().firstValue("Cache-Control").orElse("")).contains("no-store");
      assertThat(browser.change("clients/invoice", "version=0&" + fields).statusCode())
          .isEqualTo(302);
      assertThat(
              hash.equals(
                  jdbc.queryForObject(
                      "SELECT secret_hash FROM oauth_clients WHERE client_id='invoice'",
                      String.class)))
          .isTrue();
      var rotated = browser.change("clients/invoice/secret", "version=1");
      assertThat(rotated.statusCode()).isEqualTo(200);
      var replacement =
          Pattern.compile("id=\"client-secret\"[^>]*>([^<]+)").matcher(rotated.body());
      assertThat(replacement.find()).isTrue();
      assertThat(browser.machineToken(plaintext)).isEqualTo(401);
      assertThat(browser.machineToken(replacement.group(1))).isEqualTo(200);
      assertThat(browser.change("clients/invoice/secret", "version=1").statusCode()).isEqualTo(409);
      assertThat(
              jdbc.queryForObject(
                  "SELECT secret_hash FROM oauth_clients WHERE client_id='invoice'", String.class))
          .isNotEqualTo(hash);
      assertThat(
              browser
                  .save(
                      "clients",
                      fields
                          .replace("clientId=invoice", "clientId=public")
                          .replace("CLIENT_SECRET_BASIC", "NONE"))
                  .statusCode())
          .isEqualTo(400);
    }
  }

  @Test
  void managesSamlRegistrationAlongsidePublicMetadata() throws Exception {
    try (var browser = admin()) {
      browser.save("applications", "name=Invoice&audience=urn:invoice");
      var app = id("applications", "Invoice");
      var fields =
          "applicationId="
              + app
              + "&entityId=urn:invoice:sp&acsUrl=https%3A%2F%2Fsp.example.test%2Facs"
              + "&nameIdFormat=persistent&signingCertificate=&signedRequests=false"
              + "&attributes=email%3Demail%0Aroles%3Droles";
      assertThat(browser.save("saml", fields).statusCode()).isEqualTo(302);
      var sp =
          jdbc.queryForObject(
              "SELECT id FROM saml_sps WHERE entity_id='urn:invoice:sp'", UUID.class);
      assertThat(browser.get("/admin/saml/" + sp).body()).contains("urn:invoice:sp");
      assertThat(browser.change("saml/" + sp, "version=0&" + fields).statusCode()).isEqualTo(302);
      assertThat(browser.change("saml/" + sp, "version=0&" + fields).statusCode()).isEqualTo(409);
      assertThat(
              browser
                  .save(
                      "saml",
                      fields
                          .replace("urn:invoice:sp", "urn:bad")
                          .replace("signedRequests=false", "signedRequests=true"))
                  .statusCode())
          .isEqualTo(400);
      assertThat(
              browser
                  .save(
                      "saml",
                      fields
                          .replace("urn:invoice:sp", "urn:bad")
                          .replace("https%3A%2F%2Fsp.example.test%2Facs", "javascript:bad"))
                  .statusCode())
          .isEqualTo(400);
      var metadata = browser.get("/saml/metadata");
      assertThat(metadata.statusCode()).isEqualTo(200);
      assertThat(metadata.body()).contains("IDPSSODescriptor").doesNotContain("PRIVATE KEY");
      assertThat(browser.change("saml/" + sp + "/delete", "version=1").statusCode()).isEqualTo(302);
    }
  }

  @Test
  void protectsEveryAdminAreaAndMutation() throws Exception {
    try (var browser = admin()) {
      var id = UUID.randomUUID();
      var mutations =
          new String[] {
            "groups",
            "groups/" + id,
            "groups/" + id + "/delete",
            "groups/" + id + "/members",
            "applications",
            "applications/" + id,
            "applications/" + id + "/delete",
            "roles",
            "roles/" + id,
            "roles/" + id + "/delete",
            "roles/" + id + "/assignments",
            "clients",
            "clients/example",
            "clients/example/delete",
            "clients/example/secret",
            "saml",
            "saml/" + id,
            "saml/" + id + "/delete",
            "saml/import"
          };
      for (var area :
          new String[] {"groups", "applications", "roles", "clients", "saml", "audit"}) {
        assertThat(browser.get("/admin/" + area).statusCode()).isEqualTo(200);
        assertThat(browser.post("/admin/" + area, "").statusCode()).isEqualTo(403);
      }
      var csrf = token(browser.get("/admin/groups/new"));
      for (var path : mutations) {
        assertThat(browser.post("/admin/" + path, "").statusCode()).isEqualTo(403);
      }
      jdbc.update("DELETE FROM user_roles WHERE user_id=?", actor);
      for (var path : mutations) {
        assertThat(browser.post("/admin/" + path, "_csrf=" + encode(csrf)).statusCode())
            .isEqualTo(403);
      }
      for (var area :
          new String[] {"groups", "applications", "roles", "clients", "saml", "audit"}) {
        assertThat(browser.get("/admin/" + area).statusCode()).isEqualTo(403);
        assertThat(browser.post("/admin/" + area, "_csrf=" + encode(csrf)).statusCode())
            .isEqualTo(403);
      }
    }
  }

  @Test
  void removesMembershipsAssignmentsAndVersionedAggregates() throws Exception {
    try (var browser = admin()) {
      browser.save("applications", "name=Invoice&audience=urn:invoice");
      var app = id("applications", "Invoice");
      browser.save("groups", "name=Finance");
      var group = id("groups", "Finance");
      browser.save(
          "roles", "name=Approver&applicationId=" + app + "&entitlements=invoices:approve");
      var role = id("roles", "Approver");
      var members = "groups/" + group + "/members";
      assertThat(
              browser.change(members, "version=0&userId=" + actor + "&present=true").statusCode())
          .isEqualTo(302);
      assertThat(
              browser.change(members, "version=1&userId=" + actor + "&present=true").statusCode())
          .isEqualTo(302);
      assertThat(
              browser.change(members, "version=2&userId=" + actor + "&present=false").statusCode())
          .isEqualTo(302);
      assertThat(jdbc.queryForObject("SELECT count(*) FROM user_groups", Integer.class)).isZero();
      var assignments = "roles/" + role + "/assignments";
      assertThat(
              browser
                  .change(assignments, "version=0&kind=user&subjectId=" + actor + "&present=true")
                  .statusCode())
          .isEqualTo(302);
      assertThat(
              browser
                  .change(assignments, "version=1&kind=user&subjectId=" + actor + "&present=false")
                  .statusCode())
          .isEqualTo(302);
      assertThat(browser.change("roles/" + role + "/delete", "version=0").statusCode())
          .isEqualTo(409);
      assertThat(browser.change("roles/" + role + "/delete", "version=2").statusCode())
          .isEqualTo(302);
      assertThat(browser.change("groups/" + group + "/delete", "version=0").statusCode())
          .isEqualTo(409);
      assertThat(browser.change("groups/" + group + "/delete", "version=3").statusCode())
          .isEqualTo(302);
      assertThat(
              browser
                  .change("applications/" + app, "version=0&name=Invoice&audience=urn:invoice2")
                  .statusCode())
          .isEqualTo(302);
      assertThat(browser.change("applications/" + app + "/delete", "version=0").statusCode())
          .isEqualTo(409);
      assertThat(browser.change("applications/" + app + "/delete", "version=1").statusCode())
          .isEqualTo(302);
      assertThat(
              jdbc.queryForList(
                  "SELECT event_type FROM audit_log WHERE target=? ORDER BY id",
                  String.class,
                  "group:" + group + "/user:" + actor))
          .containsExactly("GROUP_MEMBER_ADDED", "GROUP_MEMBER_REMOVED");
      assertThat(
              jdbc.queryForObject(
                  "SELECT count(*) FROM audit_log"
                      + " WHERE event_type='APPLICATION_DELETED' AND target=?",
                  Integer.class,
                  "application:" + app))
          .isEqualTo(1);
    }
  }

  @Test
  void editsAndDeletesPublicClientsAndRejectsInvalidRegistrations() throws Exception {
    try (var browser = admin()) {
      browser.save("applications", "name=Invoice&audience=urn:invoice");
      var app = id("applications", "Invoice");
      var fields =
          "clientId=public&applicationId="
              + app
              + "&authMethod=NONE&grants=authorization_code&scopes=openid"
              + "&redirectUris=https%3A%2F%2Fclient.example.test%2Fcallback"
              + "&accessSeconds=600&refreshSeconds=86400";
      assertThat(browser.save("clients", fields).statusCode()).isEqualTo(302);
      for (var invalid :
          new String[] {
            fields
                .replace("clientId=public", "clientId=bad")
                .replace("accessSeconds=600", "accessSeconds=601"),
            fields
                .replace("clientId=public", "clientId=bad")
                .replace("scopes=openid", "scopes=unknown"),
            fields
                .replace("clientId=public", "clientId=bad")
                .replace("grants=authorization_code", "grants=refresh_token"),
            fields
                .replace("clientId=public", "clientId=bad")
                .replace("%2Fcallback", "%2Fcallback%23fragment")
          }) {
        assertThat(browser.save("clients", invalid).statusCode()).isEqualTo(400);
      }
      assertThat(
              browser
                  .change(
                      "clients/public",
                      "version=0&" + fields.replace("scopes=openid", "scopes=openid%0Aemail"))
                  .statusCode())
          .isEqualTo(302);
      assertThat(browser.change("clients/public", "version=0&" + fields).statusCode())
          .isEqualTo(409);
      assertThat(browser.change("clients/public/secret", "version=1").statusCode()).isEqualTo(400);
      assertThat(browser.change("clients/public/delete", "version=0").statusCode()).isEqualTo(409);
      assertThat(browser.change("clients/public/delete", "version=1").statusCode()).isEqualTo(302);
      assertThat(browser.get("/admin/clients/public").statusCode()).isEqualTo(404);
    }
  }

  @Test
  void auditPagesAreBoundedAndKeepExactActorAndDateFilters() throws Exception {
    try (var browser = admin()) {
      jdbc.update(
          "INSERT INTO audit_log(ts,actor,event_type,target)"
              + " SELECT '2026-01-02T12:00:00Z', 'user:history', 'GROUP_CREATED',"
              + " 'group:' || n FROM generate_series(1,105) n");
      var path =
          "/admin/audit?actor=user%3Ahistory&type=GROUP_CREATED" + "&from=2026-01-02&to=2026-01-02";
      var first = browser.get(path);
      assertThat(first.statusCode()).isEqualTo(200);
      assertThat(first.body().split("<tbody>")[1].split("</tbody>")[0].split("<tr")).hasSize(101);
      var cursor =
          jdbc.queryForObject(
              "SELECT min(id) FROM (SELECT id FROM audit_log WHERE actor='user:history'"
                  + " ORDER BY id DESC LIMIT 100) page",
              Long.class);
      var second = browser.get(path + "&before=" + cursor);
      assertThat(second.body().split("<tbody>")[1].split("</tbody>")[0].split("<tr")).hasSize(6);
      assertThat(second.body()).doesNotContain("Older events");
      assertThat(browser.get("/admin/audit?from=2026-02-02&to=2026-01-01").statusCode())
          .isEqualTo(400);
      assertThat(browser.get("/admin/audit?before=-1").statusCode()).isEqualTo(400);
    }
  }

  @Test
  void auditFailureRollsBackEditsAssignmentsSecretsAndDeletes() throws Exception {
    try (var browser = admin()) {
      browser.save("applications", "name=Invoice&audience=urn:invoice");
      var app = id("applications", "Invoice");
      browser.save("groups", "name=Finance");
      var group = id("groups", "Finance");
      var roleFields = "name=Approver&applicationId=" + app + "&entitlements=invoices:approve";
      browser.save("roles", roleFields);
      var role = id("roles", "Approver");
      var clientFields =
          "clientId=invoice&applicationId="
              + app
              + "&authMethod=CLIENT_SECRET_BASIC&grants=client_credentials&scopes=roles"
              + "&accessSeconds=600&refreshSeconds=86400";
      assertThat(browser.save("clients", clientFields).statusCode()).isEqualTo(200);
      var hash =
          jdbc.queryForObject(
              "SELECT secret_hash FROM oauth_clients WHERE client_id='invoice'", String.class);
      var samlFields =
          "applicationId="
              + app
              + "&entityId=urn:invoice:sp"
              + "&acsUrl=https%3A%2F%2Fsp.example.test%2Facs&nameIdFormat=persistent"
              + "&signedRequests=false&attributes=email%3Dmail";
      browser.save("saml", samlFields);
      var sp =
          jdbc.queryForObject(
              "SELECT id FROM saml_sps WHERE entity_id='urn:invoice:sp'", UUID.class);
      jdbc.execute(
          "CREATE FUNCTION fail_other_admin_audit() RETURNS trigger LANGUAGE plpgsql AS $$"
              + " BEGIN IF NEW.event_type NOT IN"
              + " ('ADMIN_ACCESS_GRANTED','ADMIN_ACCESS_DENIED') THEN"
              + " RAISE EXCEPTION 'test audit failure'; END IF; RETURN NEW; END $$");
      jdbc.execute(
          "CREATE TRIGGER fail_other_admin_audit BEFORE INSERT ON audit_log"
              + " FOR EACH ROW EXECUTE FUNCTION fail_other_admin_audit()");
      try {
        for (var request :
            new String[][] {
              {"groups/" + group, "version=0&name=Edited"},
              {"groups/" + group + "/members", "version=0&userId=" + actor + "&present=true"},
              {"applications/" + app, "version=0&name=Edited&audience=urn:edited"},
              {
                "roles/" + role,
                "version=0&" + roleFields.replace("invoices:approve", "invoices:read")
              },
              {
                "roles/" + role + "/assignments",
                "version=0&subjectId=" + group + "&kind=group&present=true"
              },
              {
                "clients/invoice",
                "version=0&" + clientFields.replace("scopes=roles", "scopes=email")
              },
              {"clients/invoice/secret", "version=0"},
              {"saml/" + sp, "version=0&" + samlFields.replace("email%3Dmail", "roles%3Droles")},
              {"groups/" + group + "/delete", "version=0"},
              {"roles/" + role + "/delete", "version=0"},
              {"clients/invoice/delete", "version=0"},
              {"saml/" + sp + "/delete", "version=0"},
              {"applications/" + app + "/delete", "version=0"}
            }) {
          assertThat(browser.change(request[0], request[1]).statusCode())
              .as(request[0])
              .isEqualTo(500);
        }
        for (var request :
            new String[][] {
              {"applications", "name=Rollback&audience=urn:rollback"},
              {"roles", roleFields.replace("name=Approver", "name=Rollback")},
              {"clients", clientFields.replace("clientId=invoice", "clientId=rollback")},
              {"saml", samlFields.replace("urn:invoice:sp", "urn:rollback:sp")}
            }) {
          assertThat(browser.save(request[0], request[1]).statusCode()).isEqualTo(500);
        }
        assertThat(jdbc.queryForObject("SELECT name FROM groups WHERE id=?", String.class, group))
            .isEqualTo("Finance");
        assertThat(jdbc.queryForObject("SELECT version FROM groups WHERE id=?", Long.class, group))
            .isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM user_groups", Integer.class)).isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM group_roles", Integer.class)).isZero();
        assertThat(
                jdbc.queryForList(
                    "SELECT entitlement FROM role_entitlements WHERE role_id=?",
                    String.class,
                    role))
            .containsExactly("invoices:approve");
        assertThat(
                jdbc.queryForList(
                    "SELECT scope FROM oauth_client_scopes WHERE client_id='invoice'",
                    String.class))
            .containsExactly("roles");
        assertThat(
                hash.equals(
                    jdbc.queryForObject(
                        "SELECT secret_hash FROM oauth_clients WHERE client_id='invoice'",
                        String.class)))
            .isTrue();
        assertThat(
                jdbc.queryForObject(
                    "SELECT attribute_mapping->>'email' FROM saml_sps WHERE id=?",
                    String.class,
                    sp))
            .isEqualTo("mail");
        for (var table : new String[] {"applications", "roles"}) {
          assertThat(
                  jdbc.queryForObject(
                      "SELECT count(*) FROM " + table + " WHERE name='Rollback'", Integer.class))
              .isZero();
        }
        assertThat(
                jdbc.queryForObject(
                    "SELECT count(*) FROM oauth_clients WHERE client_id='rollback'", Integer.class))
            .isZero();
        assertThat(
                jdbc.queryForObject(
                    "SELECT count(*) FROM saml_sps WHERE entity_id='urn:rollback:sp'",
                    Integer.class))
            .isZero();
      } finally {
        jdbc.execute("DROP TRIGGER fail_other_admin_audit ON audit_log");
        jdbc.execute("DROP FUNCTION fail_other_admin_audit()");
      }
    }
  }

  @Test
  void auditFailureRollsBackCatalogChanges() throws Exception {
    try (var browser = admin()) {
      jdbc.execute(
          "CREATE FUNCTION fail_catalog_audit() RETURNS trigger LANGUAGE plpgsql AS $$"
              + " BEGIN IF NEW.event_type = 'GROUP_CREATED' THEN"
              + " RAISE EXCEPTION 'test audit failure'; END IF; RETURN NEW; END $$");
      jdbc.execute(
          "CREATE TRIGGER fail_catalog_audit BEFORE INSERT ON audit_log"
              + " FOR EACH ROW EXECUTE FUNCTION fail_catalog_audit()");
      try {
        assertThat(browser.save("groups", "name=Rollback").statusCode()).isEqualTo(500);
        assertThat(
                jdbc.queryForObject(
                    "SELECT count(*) FROM groups WHERE name='Rollback'", Integer.class))
            .isZero();
      } finally {
        jdbc.execute("DROP TRIGGER fail_catalog_audit ON audit_log");
        jdbc.execute("DROP FUNCTION fail_catalog_audit()");
      }
    }
  }

  private UUID id(String table, String name) {
    return jdbc.queryForObject("SELECT id FROM " + table + " WHERE name=?", UUID.class, name);
  }

  private Browser admin() throws Exception {
    var browser = new Browser();
    assertThat(
            browser
                .post(
                    "/login",
                    "username=admin&password="
                        + PASSWORD
                        + "&_csrf="
                        + encode(token(browser.get("/login"))))
                .statusCode())
        .isEqualTo(302);
    return browser;
  }

  private static String encode(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8);
  }

  private static String token(HttpResponse<String> response) {
    assertThat(response.statusCode()).isEqualTo(200);
    var matcher = CSRF.matcher(response.body());
    assertThat(matcher.find()).isTrue();
    return matcher.group(1);
  }

  private final class Browser implements AutoCloseable {
    final HttpClient client =
        HttpClient.newBuilder()
            .cookieHandler(new CookieManager(null, CookiePolicy.ACCEPT_ALL))
            .build();

    int machineToken(String secret) throws Exception {
      var basic =
          java.util.Base64.getEncoder()
              .encodeToString(("invoice:" + secret).getBytes(StandardCharsets.US_ASCII));
      return client
          .send(
              HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/oauth2/token"))
                  .header("Authorization", "Basic " + basic)
                  .header("Content-Type", "application/x-www-form-urlencoded")
                  .POST(
                      HttpRequest.BodyPublishers.ofString(
                          "grant_type=client_credentials&scope=roles"))
                  .build(),
              HttpResponse.BodyHandlers.discarding())
          .statusCode();
    }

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

    HttpResponse<String> save(String area, String fields) throws Exception {
      return post(
          "/admin/" + area, fields + "&_csrf=" + encode(token(get("/admin/" + area + "/new"))));
    }

    HttpResponse<String> change(String path, String fields) throws Exception {
      return post("/admin/" + path, fields + "&_csrf=" + encode(token(get("/admin"))));
    }

    @Override
    public void close() {
      client.close();
    }
  }
}
