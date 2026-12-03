package dev.subrosa.domain;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class SamlServiceProviderTest {
  private final UUID id = UUID.randomUUID();
  private final UUID application = UUID.randomUUID();

  @Test
  void copiesAttributeMappingsAndPreservesExactCallback() {
    var mapping = new HashMap<>(Map.of("email", "mail"));
    var provider = provider("https://sp.example.test/acs?binding=post", null, false, mapping);
    mapping.put("roles", "appRoles");
    assertEquals(Map.of("email", "mail"), provider.attributes());
    assertEquals("https://sp.example.test/acs?binding=post", provider.acsUrl());
    assertThrows(
        UnsupportedOperationException.class, () -> provider.attributes().put("roles", "appRoles"));
  }

  @Test
  void rejectsUnsafeCallbacksAndInvalidPublicCertificates() {
    for (var callback :
        new String[] {
          "/relative",
          "javascript:alert(1)",
          "https://sp.example.test/acs#fragment",
          "https://user:password@sp.example.test/acs"
        }) {
      assertThrows(IllegalArgumentException.class, () -> provider(callback, null, false, Map.of()));
    }
    for (var certificate :
        new String[] {
          "not a certificate",
          "-----BEGIN PRIVATE KEY-----invalid-----END PRIVATE KEY-----",
          "-----BEGIN CERTIFICATE-----invalid-----END CERTIFICATE-----"
        }) {
      assertThrows(
          IllegalArgumentException.class,
          () -> provider("https://sp.example.test/acs", certificate, true, Map.of()));
    }
    assertThrows(
        IllegalArgumentException.class,
        () -> provider("https://sp.example.test/acs", null, true, Map.of()));
  }

  @Test
  void rejectsUnsupportedOrAmbiguousAttributeMappings() {
    for (var mapping :
        java.util.List.of(
            Map.of("password", "password"),
            Map.of("email", "bad name"),
            Map.of("email", "same", "roles", "same"))) {
      assertThrows(
          IllegalArgumentException.class,
          () -> provider("https://sp.example.test/acs", null, false, mapping));
    }
  }

  private SamlServiceProvider provider(
      String callback, String certificate, boolean signed, Map<String, String> attributes) {
    return new SamlServiceProvider(
        id,
        application,
        "urn:example:sp",
        callback,
        "persistent",
        certificate,
        signed,
        attributes,
        null);
  }
}
