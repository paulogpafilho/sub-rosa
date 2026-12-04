package dev.subrosa.demo.saml;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

@SpringBootTest(
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = {
      "spring.security.saml2.relyingparty.registration.sub-rosa.assertingparty.metadata-uri="
          + "classpath:idp-metadata.xml"
    })
class SamlDemoIT {
  @LocalServerPort int port;

  @Test
  void publishesSpMetadataAndStartsRedirectLoginWithoutUsingIdpProtocolCode() throws Exception {
    try (var browser = HttpClient.newHttpClient()) {
      var metadata =
          browser.send(
              HttpRequest.newBuilder(
                      URI.create(
                          "http://localhost:" + port + "/saml2/service-provider-metadata/sub-rosa"))
                  .GET()
                  .build(),
              HttpResponse.BodyHandlers.ofString());
      assertThat(metadata.statusCode()).isEqualTo(200);
      assertThat(metadata.body())
          .contains("SPSSODescriptor", "http://saml.localtest.me:8082/login/saml2/sso/sub-rosa");
      var login =
          browser.send(
              HttpRequest.newBuilder(
                      URI.create("http://localhost:" + port + "/saml2/authenticate/sub-rosa"))
                  .GET()
                  .build(),
              HttpResponse.BodyHandlers.ofString());
      assertThat(login.statusCode()).isEqualTo(302);
      assertThat(login.headers().firstValue("Location").orElseThrow())
          .startsWith("https://idp.example/saml/sso?SAMLRequest=")
          .contains("RelayState=");
    }
  }
}
