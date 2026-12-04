package dev.subrosa.web;

import static org.assertj.core.api.Assertions.assertThat;

import dev.subrosa.domain.OAuthAdministration;
import dev.subrosa.domain.OAuthClient;
import dev.subrosa.domain.OAuthRegistration;
import dev.subrosa.domain.SamlAdministration;
import dev.subrosa.domain.SamlServiceProvider;
import dev.subrosa.saml.SamlXml;
import java.io.ByteArrayOutputStream;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.saml.saml2.core.StatusCode;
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
class SamlIT {
  private static final String PASSWORD = "saml-integration-password";
  private static final String ISSUER = "http://idp.localtest.me:9000";
  private static final String ENTITY = "https://sp.example";
  private static final String ACS = ENTITY + "/acs";
  private static final Pattern CSRF = Pattern.compile("name=\"_csrf\"[^>]*value=\"([^\"]+)\"");
  private static final Pattern RESPONSE =
      Pattern.compile("name=\"SAMLResponse\"[^>]*value=\"([^\"]+)\"");
  @Container static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:16");

  @DynamicPropertySource
  static void properties(DynamicPropertyRegistry registry) {
    registry.add("IDP_DB_URL", POSTGRES::getJdbcUrl);
    registry.add("IDP_KEY_ENCRYPTION_SECRET", () -> "a1".repeat(32));
    registry.add("DB_USER", POSTGRES::getUsername);
    registry.add("DB_PASSWORD", POSTGRES::getPassword);
    registry.add("IDP_ISSUER", () -> ISSUER);
    registry.add("IDP_ADMIN_USER", () -> "admin");
    registry.add("IDP_ADMIN_PASSWORD", () -> PASSWORD);
    registry.add("IDP_BCRYPT_COST", () -> "10");
    registry.add("IDP_IP_ATTEMPTS", () -> "200");
  }

  @LocalServerPort int port;
  @Autowired JdbcTemplate jdbc;
  @Autowired SamlAdministration providers;
  @Autowired OAuthAdministration clients;
  SamlServiceProvider sp;
  UUID actor;

  @BeforeEach
  void prepare() {
    jdbc.update("DELETE FROM applications WHERE name <> 'Sub-Rosa IdP'");
    jdbc.update("UPDATE users SET enabled=true,failed_attempts=0,locked_until=NULL");
    actor = jdbc.queryForObject("SELECT id FROM users WHERE username='admin'", UUID.class);
    var app = UUID.randomUUID();
    jdbc.update(
        "INSERT INTO applications(id,name,audience) VALUES (?,'SAML test','urn:saml-test')", app);
    providers.save(
        new SamlServiceProvider(
            UUID.randomUUID(),
            app,
            ENTITY,
            ACS,
            "persistent",
            null,
            false,
            Map.of("uid", "uid", "roles", "roles"),
            null),
        actor.toString());
    sp = providers.providers().getFirst();
    clients.save(
        new OAuthRegistration(
            "saml-sso-test",
            app,
            OAuthClient.AuthMethod.NONE,
            Set.of("authorization_code"),
            Set.of("openid"),
            Set.of(ENTITY + "/callback"),
            600,
            86400,
            null),
        actor.toString());
  }

  @Test
  void metadataIsPublicAndProtocolsShareTheSameAuthenticatedSession() throws Exception {
    try (var browser = browser()) {
      var metadata = get(browser, "/saml/metadata");
      assertThat(metadata.statusCode()).isEqualTo(200);
      assertThat(metadata.body())
          .contains("IDPSSODescriptor", "HTTP-Redirect", "HTTP-POST")
          .doesNotContain("PRIVATE KEY");
      login(browser);
      var oidc =
          get(
              browser,
              "/oauth2/authorize?client_id=saml-sso-test&redirect_uri="
                  + encode(ENTITY + "/callback")
                  + "&response_type=code&scope=openid"
                  + "&code_challenge="
                  + "a".repeat(43)
                  + "&code_challenge_method=S256");
      assertThat(oidc.statusCode()).isEqualTo(302);
      assertThat(oidc.headers().firstValue("Location").orElseThrow())
          .startsWith(ENTITY + "/callback?code=");
      var result = postRequest(browser, request("", ACS), "a<&\"b");
      assertThat(result.statusCode()).isEqualTo(200);
      assertThat(result.headers().firstValue("Cache-Control")).contains("no-store");
      assertThat(result.headers().firstValue("Content-Security-Policy").orElseThrow())
          .contains("form-action https://sp.example");
      assertThat(result.body())
          .contains("a&lt;&amp;&quot;b")
          .doesNotContain(PASSWORD, "name=\"_csrf\"");
      var response = response(result);
      assertThat(response.getAssertions().getFirst().getSubject().getNameID().getValue())
          .isEqualTo(actor.toString());
      assertThat(
              jdbc.queryForObject(
                  "SELECT count(*) FROM audit_log WHERE event_type='SAML_RESPONSE_ISSUED'"
                      + " AND target=?",
                  Integer.class,
                  "saml:" + sp.id()))
          .isEqualTo(1);
    }
  }

  @Test
  void passiveAnonymousReturnsSignedNoPassiveAndDoesNotCreateLoginFlow() throws Exception {
    try (var browser = browser()) {
      var result = postRequest(browser, request(" IsPassive=\"true\"", ACS), "state");
      assertThat(result.statusCode()).isEqualTo(200);
      var message = response(result);
      assertThat(message.getStatus().getStatusCode().getStatusCode().getValue())
          .isEqualTo(StatusCode.NO_PASSIVE);
      assertThat(message.getAssertions()).isEmpty();
      assertThat(message.isSigned()).isTrue();
      assertThat(get(browser, "/saml/sso/resume").statusCode()).isEqualTo(400);
    }
  }

  @Test
  void redirectLoginResumesOnceAndForceAuthnRequiresNewAuthentication() throws Exception {
    try (var browser = browser()) {
      var xml = request(" ForceAuthn=\"true\"", ACS);
      login(browser);
      var redirect = get(browser, redirectRequest(xml));
      assertThat(redirect.statusCode()).isEqualTo(302);
      assertThat(redirect.headers().firstValue("Location").orElseThrow()).endsWith("/login");
      assertThat(get(browser, "/").statusCode()).isEqualTo(302);
      var loggedIn = login(browser);
      assertThat(loggedIn.headers().firstValue("Location").orElseThrow())
          .endsWith("/saml/sso/resume");
      var result = get(browser, "/saml/sso/resume");
      assertThat(result.statusCode()).isEqualTo(200);
      assertThat(response(result).getStatus().getStatusCode().getValue())
          .isEqualTo(StatusCode.SUCCESS);
      assertThat(get(browser, "/saml/sso/resume").statusCode()).isEqualTo(400);
      assertThat(
              postRequest(browser, xml.replace(" ForceAuthn=\"true\"", ""), "state").statusCode())
          .isEqualTo(400);
    }
  }

  @Test
  void wrongCallbacksMalformedInputAndDuplicatesNeverProduceResponseForms() throws Exception {
    try (var browser = browser()) {
      for (var xml :
          List.of(
              request("", ACS + "/other"),
              request("", ACS)
                  .replace(ENTITY + "</saml:Issuer>", "https://unknown.example</saml:Issuer>"),
              "<!DOCTYPE x>" + request("", ACS))) {
        var result = postRequest(browser, xml, "state");
        assertThat(result.statusCode()).isEqualTo(400);
        assertThat(result.body()).doesNotContain("SAMLResponse", "https://unknown.example");
      }
      assertThat(post(browser, "/saml/sso", "SAMLRequest=a&SAMLRequest=b").statusCode())
          .isEqualTo(400);
      assertThat(
              post(browser, "/saml/sso", "SAMLRequest=a&RelayState=" + "x".repeat(81)).statusCode())
          .isEqualTo(400);
      assertThat(post(browser, "/login", "username=admin&password=ignored").statusCode())
          .isEqualTo(403);
      assertThat(post(browser, "/logout", "").statusCode()).isEqualTo(403);
      assertThat(get(browser, "/saml/unimplemented").statusCode()).isNotEqualTo(200);
    }
  }

  @Test
  void pendingLoginRejectsChangedRegistrationAndDisabledUser() throws Exception {
    try (var browser = browser()) {
      assertThat(postRequest(browser, request("", ACS), "state").statusCode()).isEqualTo(302);
      jdbc.update("UPDATE saml_sps SET version=version+1 WHERE id=?", sp.id());
      login(browser);
      assertThat(get(browser, "/saml/sso/resume").statusCode()).isEqualTo(400);
      jdbc.update("UPDATE users SET enabled=false WHERE id=?", actor);
      var result = postRequest(browser, request("", ACS), "state");
      assertThat(result.statusCode()).isEqualTo(200);
      assertThat(response(result).getAssertions()).isEmpty();
      assertThat(response(result).getStatus().getStatusCode().getValue())
          .isEqualTo(StatusCode.RESPONDER);
    }
  }

  @Test
  void concurrentReplayHasExactlyOneResponseAndOneAuditEvent() throws Exception {
    try (var browser = browser();
        var executor = Executors.newFixedThreadPool(2)) {
      login(browser);
      var xml = request("", ACS);
      Callable<Integer> submit = () -> postRequest(browser, xml, "state").statusCode();
      var results = executor.invokeAll(List.of(submit, submit));
      assertThat(List.of(results.get(0).get(), results.get(1).get()))
          .containsExactlyInAnyOrder(200, 400);
      assertThat(
              jdbc.queryForObject(
                  "SELECT count(*) FROM audit_log WHERE event_type='SAML_RESPONSE_ISSUED'"
                      + " AND target=?",
                  Integer.class,
                  "saml:" + sp.id()))
          .isEqualTo(1);
    }
  }

  @Test
  void auditFailureRollsBackReplayClaim() throws Exception {
    try (var browser = browser()) {
      login(browser);
      var xml = request("", ACS);
      jdbc.execute(
          """
          CREATE FUNCTION fail_saml_audit() RETURNS trigger LANGUAGE plpgsql AS $$
          BEGIN
            IF NEW.event_type='SAML_RESPONSE_ISSUED' THEN
              RAISE EXCEPTION 'simulated audit failure';
            END IF;
            RETURN NEW;
          END; $$
          """);
      jdbc.execute(
          "CREATE TRIGGER fail_saml_audit BEFORE INSERT ON audit_log"
              + " FOR EACH ROW EXECUTE FUNCTION fail_saml_audit()");
      try {
        assertThat(postRequest(browser, xml, "state").statusCode()).isEqualTo(500);
        assertThat(
                jdbc.queryForObject(
                    "SELECT count(*) FROM saml_requests WHERE provider_id=?",
                    Integer.class,
                    sp.id()))
            .isZero();
      } finally {
        jdbc.execute("DROP TRIGGER fail_saml_audit ON audit_log");
        jdbc.execute("DROP FUNCTION fail_saml_audit()");
      }
      assertThat(postRequest(browser, xml, "state").statusCode()).isEqualTo(200);
    }
  }

  @Test
  void metadataUploadRequiresAdminAndCsrfAndProducesReviewableForm() throws Exception {
    try (var browser = browser()) {
      assertThat(post(browser, "/admin/saml/import", "").statusCode()).isEqualTo(403);
      login(browser);
      assertThat(get(browser, "/admin/saml/new").statusCode()).isEqualTo(403);
      jdbc.update(
          "INSERT INTO user_roles VALUES (?, '00000000-0000-0000-0000-000000000002')", actor);
      try {
        var page = get(browser, "/admin/saml/new");
        var csrf = CSRF.matcher(page.body());
        assertThat(csrf.find()).isTrue();
        var xml =
            """
            <md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
                entityID="https://imported.example">
              <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                <md:AssertionConsumerService
                    Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
                    Location="https://imported.example/acs" index="0"/>
              </md:SPSSODescriptor>
            </md:EntityDescriptor>
            """;
        var result = upload(browser, xml, csrf.group(1));
        assertThat(result.statusCode()).isEqualTo(200);
        assertThat(result.body())
            .contains(
                "value=\"https://imported.example\"",
                "value=\"https://imported.example/acs\"",
                "name=\"_csrf\"");
        assertThat(providers.providers()).hasSize(1);
        assertThat(upload(browser, xml, "wrong-csrf").statusCode()).isEqualTo(403);
        assertThat(upload(browser, "<!DOCTYPE x>" + xml, csrf.group(1)).statusCode())
            .isEqualTo(400);
      } finally {
        jdbc.update(
            "DELETE FROM user_roles WHERE user_id=? AND role_id="
                + "'00000000-0000-0000-0000-000000000002'",
            actor);
      }
    }
  }

  private HttpResponse<String> upload(HttpClient browser, String xml, String csrf)
      throws Exception {
    String boundary = "saml-metadata-boundary";
    String body =
        "--"
            + boundary
            + "\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\n"
            + csrf
            + "\r\n--"
            + boundary
            + "\r\nContent-Disposition: form-data; name=\"applicationId\"\r\n\r\n"
            + sp.applicationId()
            + "\r\n--"
            + boundary
            + "\r\nContent-Disposition: form-data; name=\"metadata\";"
            + " filename=\"metadata.xml\"\r\nContent-Type: application/xml\r\n\r\n"
            + xml
            + "\r\n--"
            + boundary
            + "--\r\n";
    return browser.send(
        HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/admin/saml/import"))
            .header("Content-Type", "multipart/form-data; boundary=" + boundary)
            .POST(HttpRequest.BodyPublishers.ofString(body))
            .build(),
        HttpResponse.BodyHandlers.ofString());
  }

  @Test
  void samlSeedIsExplicitRepeatableAndPreservesExistingTrust() throws Exception {
    var app = UUID.fromString("10000000-0000-0000-0000-000000000001");
    jdbc.update("INSERT INTO applications(id,name,audience) VALUES (?,'Seed app','urn:seed')", app);
    POSTGRES.copyFileToContainer(
        org.testcontainers.utility.MountableFile.forHostPath(
            java.nio.file.Path.of("../deploy/seed-saml.sql").toAbsolutePath()),
        "/tmp/seed-saml.sql");
    var missing =
        POSTGRES.execInContainer(
            "psql",
            "-U",
            POSTGRES.getUsername(),
            "-d",
            POSTGRES.getDatabaseName(),
            "-f",
            "/tmp/seed-saml.sql");
    assertThat(missing.getExitCode()).isNotZero();
    for (int index = 0; index < 2; index++) {
      var result =
          POSTGRES.execInContainer(
              "psql",
              "-U",
              POSTGRES.getUsername(),
              "-d",
              POSTGRES.getDatabaseName(),
              "-v",
              "seed_entity_id=https://seed.example",
              "-v",
              "seed_acs_url=https://seed.example/acs",
              "-f",
              "/tmp/seed-saml.sql");
      assertThat(result.getExitCode()).withFailMessage(result.getStderr()).isZero();
    }
    var changed =
        POSTGRES.execInContainer(
            "psql",
            "-U",
            POSTGRES.getUsername(),
            "-d",
            POSTGRES.getDatabaseName(),
            "-v",
            "seed_entity_id=https://other.example",
            "-v",
            "seed_acs_url=https://other.example/acs",
            "-f",
            "/tmp/seed-saml.sql");
    assertThat(changed.getExitCode()).isZero();
    var seeded =
        providers.find(UUID.fromString("40000000-0000-0000-0000-000000000001")).orElseThrow();
    assertThat(seeded.entityId()).isEqualTo("https://seed.example");
    assertThat(seeded.acsUrl()).isEqualTo("https://seed.example/acs");
    assertThat(seeded.version()).isZero();
  }

  @Test
  void missingEmailNameIdReturnsSignedFailureWithoutClaimingSuccess() throws Exception {
    try (var browser = browser()) {
      login(browser);
      jdbc.update("UPDATE users SET email=NULL WHERE id=?", actor);
      jdbc.update(
          "UPDATE saml_sps SET name_id_format='emailAddress',version=version+1 WHERE id=?",
          sp.id());
      var result = postRequest(browser, request("", ACS), "state");
      assertThat(result.statusCode()).isEqualTo(200);
      assertThat(response(result).getAssertions()).isEmpty();
      assertThat(response(result).isSigned()).isTrue();
      assertThat(
              jdbc.queryForObject(
                  "SELECT count(*) FROM audit_log"
                      + " WHERE event_type='SAML_RESPONSE_ISSUED' AND target=?",
                  Integer.class,
                  "saml:" + sp.id()))
          .isZero();
    }
  }

  private String request(String flags, String acs) {
    return """
        <samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
          xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_%s" Version="2.0"
          IssueInstant="%s" Destination="%s/saml/sso" AssertionConsumerServiceURL="%s"%s>
          <saml:Issuer>%s</saml:Issuer></samlp:AuthnRequest>
        """
        .formatted(UUID.randomUUID(), Instant.now(), ISSUER, acs, flags, ENTITY);
  }

  private static HttpClient browser() {
    return HttpClient.newBuilder()
        .cookieHandler(new CookieManager(null, CookiePolicy.ACCEPT_ALL))
        .build();
  }

  private HttpResponse<String> login(HttpClient browser) throws Exception {
    var page = get(browser, "/login");
    var csrf = CSRF.matcher(page.body());
    assertThat(csrf.find()).isTrue();
    return post(
        browser,
        "/login",
        "username=admin&password=" + encode(PASSWORD) + "&_csrf=" + encode(csrf.group(1)));
  }

  private HttpResponse<String> postRequest(HttpClient browser, String xml, String state)
      throws Exception {
    return post(
        browser,
        "/saml/sso",
        "SAMLRequest="
            + encode(Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8)))
            + "&RelayState="
            + encode(state));
  }

  private HttpResponse<String> get(HttpClient browser, String path) throws Exception {
    return browser.send(
        HttpRequest.newBuilder(URI.create("http://localhost:" + port + path)).GET().build(),
        HttpResponse.BodyHandlers.ofString());
  }

  private HttpResponse<String> post(HttpClient browser, String path, String form) throws Exception {
    return browser.send(
        HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(form))
            .build(),
        HttpResponse.BodyHandlers.ofString());
  }

  private static Response response(HttpResponse<String> http) {
    var matcher = RESPONSE.matcher(http.body());
    assertThat(matcher.find()).isTrue();
    return (Response) SamlXml.read(Base64.getDecoder().decode(matcher.group(1)));
  }

  private static String redirectRequest(String xml) throws Exception {
    var bytes = new ByteArrayOutputStream();
    var deflater = new Deflater(Deflater.DEFAULT_COMPRESSION, true);
    try (var output = new DeflaterOutputStream(bytes, deflater)) {
      output.write(xml.getBytes(StandardCharsets.UTF_8));
    } finally {
      deflater.end();
    }
    return "/saml/sso?SAMLRequest="
        + encode(Base64.getEncoder().encodeToString(bytes.toByteArray()));
  }

  private static String encode(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8);
  }
}
