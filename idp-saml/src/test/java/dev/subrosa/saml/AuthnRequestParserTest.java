package dev.subrosa.saml;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import dev.subrosa.domain.SamlServiceProvider;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;
import org.junit.jupiter.api.Test;

class AuthnRequestParserTest {
  static final Instant NOW = Instant.parse("2026-12-04T12:00:00Z");
  static final String SSO = "https://idp.example/saml/sso";
  static final SamlServiceProvider SP =
      new SamlServiceProvider(
          UUID.randomUUID(),
          UUID.randomUUID(),
          "https://sp.example",
          "https://sp.example/acs",
          "persistent",
          null,
          false,
          Map.of("uid", "uid"),
          0L);

  private final AuthnRequestParser parser =
      new AuthnRequestParser(Clock.fixed(NOW, ZoneOffset.UTC), SSO);

  @Test
  void acceptsPostAndRawDeflatedRedirectWithoutChangingIdentifiers() throws Exception {
    var xml = request("_one", "");
    var parsed = parser.parse(post(xml), false);
    assertEquals("_one", parsed.getID());
    assertEquals(SP.entityId(), parsed.getIssuer().getValue());
    parser.validate(parsed, SP, Map.of(), false);
    var bytes = new ByteArrayOutputStream();
    var deflater = new Deflater(Deflater.DEFAULT_COMPRESSION, true);
    try (var output = new DeflaterOutputStream(bytes, deflater)) {
      output.write(xml.getBytes(StandardCharsets.UTF_8));
    } finally {
      deflater.end();
    }
    assertEquals(
        "_one",
        parser.parse(Base64.getEncoder().encodeToString(bytes.toByteArray()), true).getID());
  }

  @Test
  void rejectsWrongAcsDestinationIssuerTimeAndUnsupportedFeatures() {
    for (var xml :
        new String[] {
          request("_one", "").replace(SP.acsUrl(), SP.acsUrl() + "/other"),
          request("_one", "").replace(SSO, SSO + "/other"),
          request("_one", "")
              .replace(SP.entityId() + "</saml:Issuer>", "https://other.example</saml:Issuer>"),
          request("_one", "").replace(NOW.toString(), NOW.minusSeconds(301).toString()),
          request("_one", "").replace(NOW.toString(), NOW.plusSeconds(31).toString()),
          request("_one", "").replace("Version=\"2.0\"", "Version=\"1.1\""),
          request("_one", "").replace("AssertionConsumerServiceURL", "UnsupportedURL"),
          request("_one", "<samlp:RequestedAuthnContext Comparison=\"exact\"/>"),
          request("_one", "").replace(" ID=\"_one\"", " ID=\"not valid\"")
        }) {
      assertThrows(
          IllegalArgumentException.class,
          () -> parser.validate(parser.parse(post(xml), false), SP, Map.of(), false),
          xml);
    }
  }

  @Test
  void rejectsEntitiesOversizedInputAndNonRequestRoots() {
    for (var xml :
        new String[] {
          "<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///never-read'>]>" + request("_one", ""),
          request("_one", "").replace("AuthnRequest", "Response"),
          request("_one", " ".repeat(70000))
        }) {
      assertThrows(IllegalArgumentException.class, () -> parser.parse(post(xml), false));
    }
    assertThrows(IllegalArgumentException.class, () -> parser.parse("invalid!", false));
  }

  @Test
  void rejectsMissingRequiredSignatureAndBadOptionalSignature() {
    var signed =
        new SamlServiceProvider(
            SP.id(),
            SP.applicationId(),
            SP.entityId(),
            SP.acsUrl(),
            SP.nameIdFormat(),
            TestCredentials.certificate(),
            true,
            SP.attributes(),
            0L);
    assertThrows(
        IllegalArgumentException.class,
        () ->
            parser.validate(
                parser.parse(post(request("_one", "")), false), signed, Map.of(), false));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            parser.validate(
                parser.parse(post(request("_one", "")), true),
                SP,
                Map.of("SigAlg", "bad", "Signature", "bad"),
                true));
  }

  @Test
  void verifiesRedirectSignatureOverTheOriginalEncodedOctets() throws Exception {
    final var sp =
        new SamlServiceProvider(
            SP.id(),
            SP.applicationId(),
            SP.entityId(),
            SP.acsUrl(),
            SP.nameIdFormat(),
            TestCredentials.certificate(),
            true,
            SP.attributes(),
            0L);
    var raw = new java.util.HashMap<String, String>();
    raw.put("SAMLRequest", "original%2fencoded%2Bvalue%3D");
    raw.put("RelayState", "state%20value");
    raw.put(
        "SigAlg",
        java.net.URLEncoder.encode(
            org.opensaml.xmlsec.signature.support.SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256,
            StandardCharsets.UTF_8));
    var input =
        "SAMLRequest="
            + raw.get("SAMLRequest")
            + "&RelayState="
            + raw.get("RelayState")
            + "&SigAlg="
            + raw.get("SigAlg");
    var signer = java.security.Signature.getInstance("SHA256withRSA");
    signer.initSign(TestCredentials.keyPair().getPrivate());
    signer.update(input.getBytes(StandardCharsets.US_ASCII));
    raw.put(
        "Signature",
        java.net.URLEncoder.encode(
            Base64.getEncoder().encodeToString(signer.sign()), StandardCharsets.UTF_8));
    final var request = parser.parse(post(request("_signed", "")), false);
    parser.validate(request, sp, raw, true);
    raw.put("RelayState", "state+value");
    assertThrows(IllegalArgumentException.class, () -> parser.validate(request, sp, raw, true));
  }

  @Test
  void verifiesPostXmlSignatureAndRejectsTamperingAndDuplicateIds() throws Exception {
    final var request = parser.parse(post(request("_signed", "")), false);
    org.opensaml.xmlsec.signature.Signature signature =
        SamlXml.build(org.opensaml.xmlsec.signature.Signature.DEFAULT_ELEMENT_NAME);
    var pair = TestCredentials.keyPair();
    signature.setSigningCredential(
        new org.opensaml.security.credential.BasicCredential(pair.getPublic(), pair.getPrivate()));
    signature.setSignatureAlgorithm(
        org.opensaml.xmlsec.signature.support.SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256);
    signature.setCanonicalizationAlgorithm(
        org.opensaml.xmlsec.signature.support.SignatureConstants.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);
    request.setSignature(signature);
    ((org.opensaml.saml.common.SAMLObjectContentReference)
            signature.getContentReferences().getFirst())
        .setDigestAlgorithm(
            org.opensaml.xmlsec.signature.support.SignatureConstants.ALGO_ID_DIGEST_SHA256);
    org.opensaml.core.xml.util.XMLObjectSupport.marshall(request);
    org.opensaml.xmlsec.signature.support.Signer.signObject(signature);
    var xml = SamlXml.write(request);
    final var sp =
        new SamlServiceProvider(
            SP.id(),
            SP.applicationId(),
            SP.entityId(),
            SP.acsUrl(),
            SP.nameIdFormat(),
            TestCredentials.certificate(),
            true,
            SP.attributes(),
            0L);
    parser.validate(parser.parse(post(xml), false), sp, Map.of(), false);
    var tampered = xml.replace("_signed", "_tampered");
    assertThrows(
        IllegalArgumentException.class,
        () -> parser.validate(parser.parse(post(tampered), false), sp, Map.of(), false));
    var duplicate = request("_duplicate", "<samlp:Extensions ID=\"_duplicate\"/>");
    assertThrows(IllegalArgumentException.class, () -> parser.parse(post(duplicate), false));
  }

  static String request(String id, String children) {
    return """
        <samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
          xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="%s" Version="2.0"
          IssueInstant="%s" Destination="%s" AssertionConsumerServiceURL="%s"
          ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">
          <saml:Issuer>%s</saml:Issuer>%s</samlp:AuthnRequest>
        """
        .formatted(id, NOW, SSO, SP.acsUrl(), SP.entityId(), children);
  }

  static String post(String xml) {
    return Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8));
  }
}
