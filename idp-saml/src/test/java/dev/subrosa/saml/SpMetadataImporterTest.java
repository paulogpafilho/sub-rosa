package dev.subrosa.saml;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class SpMetadataImporterTest {
  private final SpMetadataImporter importer = new SpMetadataImporter();

  @Test
  void importsOneExplicitPostAcsWithoutFetchingRemoteMaterial() {
    var result = importer.read(metadata("https://sp.example/acs").getBytes(StandardCharsets.UTF_8));
    assertEquals("https://sp.example", result.entityId());
    assertEquals("https://sp.example/acs", result.acsUrl());
    assertEquals("persistent", result.nameIdFormat());
  }

  @Test
  void rejectsAmbiguousRemoteAndEntityExpandingMetadata() {
    for (var xml :
        new String[] {
          "<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'https://never-fetch.example'>]>"
              + metadata("https://sp.example/acs"),
          metadata("javascript:alert(1)"),
          metadata("https://sp.example/acs")
              .replace(
                  "</md:SPSSODescriptor>",
                  "<md:AssertionConsumerService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"https://other.example/acs\" index=\"1\"/></md:SPSSODescriptor>"),
          metadata("https://sp.example/acs")
              .replace("AuthnRequestsSigned=\"false\"", "AuthnRequestsSigned=\"true\""),
          metadata("https://sp.example/acs")
              .replace(
                  "</md:SPSSODescriptor>",
                  "<md:Extensions/>" + " ".repeat(70000) + "</md:SPSSODescriptor>")
        }) {
      assertThrows(
          IllegalArgumentException.class,
          () -> importer.read(xml.getBytes(StandardCharsets.UTF_8)));
    }
  }

  static String metadata(String acs) {
    return """
        <md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
            entityID="https://sp.example">
          <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"
              AuthnRequestsSigned="false">
            <md:AssertionConsumerService
                Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="%s" index="0"/>
          </md:SPSSODescriptor>
        </md:EntityDescriptor>
        """
        .formatted(acs);
  }
}
