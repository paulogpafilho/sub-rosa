package dev.subrosa.saml;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.subrosa.domain.EffectiveAccess;
import dev.subrosa.domain.Entitlement;
import dev.subrosa.domain.KeyProvider;
import dev.subrosa.domain.User;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.saml.saml2.core.StatusCode;
import org.opensaml.saml.security.impl.SAMLSignatureProfileValidator;
import org.opensaml.security.credential.BasicCredential;
import org.opensaml.xmlsec.signature.support.SignatureValidator;

class SamlResponseFactoryTest {
  static final KeyProvider KEYS =
      new KeyProvider() {
        @Override
        public SigningCredentials activeSigningKey() {
          var pair = TestCredentials.keyPair();
          return new SigningCredentials("test", (RSAPublicKey) pair.getPublic(), pair.getPrivate());
        }

        @Override
        public List<PublicKey> verificationKeys() {
          return List.of(
              new PublicKey("test", activeSigningKey().publicKey(), TestCredentials.certificate()));
        }
      };
  private final Clock clock = Clock.fixed(AuthnRequestParserTest.NOW, ZoneOffset.UTC);
  private final User user =
      new User(
          UUID.randomUUID(),
          "alice",
          "alice@example.test",
          "unused",
          true,
          0,
          null,
          clock.instant());
  private final SamlResponseFactory factory =
      new SamlResponseFactory(clock, "https://idp.example", KEYS, true);

  @Test
  void signsAssertionAndResponseAndBindsEveryRecipientAndTime() throws Exception {
    var response = success();
    assertEquals("_request", response.getInResponseTo());
    assertEquals(AuthnRequestParserTest.SP.acsUrl(), response.getDestination());
    assertEquals(StatusCode.SUCCESS, response.getStatus().getStatusCode().getValue());
    var assertion = response.getAssertions().getFirst();
    assertEquals(user.id().toString(), assertion.getSubject().getNameID().getValue());
    var confirmation =
        assertion.getSubject().getSubjectConfirmations().getFirst().getSubjectConfirmationData();
    assertEquals("_request", confirmation.getInResponseTo());
    assertEquals(response.getDestination(), confirmation.getRecipient());
    assertEquals(clock.instant().plusSeconds(300), confirmation.getNotOnOrAfter());
    assertEquals(clock.instant().minusSeconds(30), assertion.getConditions().getNotBefore());
    assertEquals(clock.instant().plusSeconds(300), assertion.getConditions().getNotOnOrAfter());
    assertEquals(
        AuthnRequestParserTest.SP.entityId(),
        assertion
            .getConditions()
            .getAudienceRestrictions()
            .getFirst()
            .getAudiences()
            .getFirst()
            .getURI());
    assertEquals(
        clock.instant().minusSeconds(60),
        assertion.getAuthnStatements().getFirst().getAuthnInstant());
    new SAMLSignatureProfileValidator().validate(response.getSignature());
    new SAMLSignatureProfileValidator().validate(assertion.getSignature());
    var credential = new BasicCredential(KEYS.activeSigningKey().publicKey());
    SignatureValidator.validate(response.getSignature(), credential);
    SignatureValidator.validate(assertion.getSignature(), credential);
    assertFalse(SamlXml.write(response).contains("unused"));
  }

  @Test
  void rejectsTamperingWithSignedAssertion() throws Exception {
    var response = success();
    var xml = SamlXml.write(response).replace(user.id().toString(), UUID.randomUUID().toString());
    var tampered = (Response) SamlXml.read(xml.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    assertThrows(
        org.opensaml.xmlsec.signature.support.SignatureException.class,
        () ->
            SignatureValidator.validate(
                tampered.getAssertions().getFirst().getSignature(),
                new BasicCredential(KEYS.activeSigningKey().publicKey())));
  }

  @Test
  void failureHasSignedStatusAndNoIdentityAssertion() {
    var response = factory.failure(request(), AuthnRequestParserTest.SP, StatusCode.NO_PASSIVE);
    assertTrue(response.getAssertions().isEmpty());
    assertNotNull(response.getSignature());
    assertEquals(StatusCode.RESPONDER, response.getStatus().getStatusCode().getValue());
    assertEquals(
        StatusCode.NO_PASSIVE, response.getStatus().getStatusCode().getStatusCode().getValue());
  }

  @Test
  void metadataPublishesOnlyPublicCertificatesAndBothRequestBindings() {
    var xml = new SamlMetadataFactory("https://idp.example", KEYS).create();
    assertTrue(xml.contains("HTTP-Redirect"));
    assertTrue(xml.contains("HTTP-POST"));
    assertTrue(xml.contains("X509Certificate"));
    assertFalse(xml.contains("PRIVATE KEY"));
    assertFalse(xml.contains("SingleLogoutService"));
  }

  @Test
  void independentJdkXmlSignatureImplementationValidatesBothSignatures() throws Exception {
    var response = success();
    var assertion = response.getAssertions().getFirst();
    var signatures =
        response
            .getDOM()
            .getElementsByTagNameNS(javax.xml.crypto.dsig.XMLSignature.XMLNS, "Signature");
    assertEquals(2, signatures.getLength());
    for (int index = 0; index < signatures.getLength(); index++) {
      var context =
          new javax.xml.crypto.dsig.dom.DOMValidateContext(
              KEYS.activeSigningKey().publicKey(), signatures.item(index));
      context.setIdAttributeNS(response.getDOM(), null, "ID");
      context.setIdAttributeNS(assertion.getDOM(), null, "ID");
      var signature =
          javax.xml.crypto.dsig.XMLSignatureFactory.getInstance("DOM")
              .unmarshalXMLSignature(context);
      assertTrue(signature.validate(context));
    }
  }

  @Test
  void responseSigningSettingCannotDisableAssertionOrErrorSignatures() {
    var assertionOnly = new SamlResponseFactory(clock, "https://idp.example", KEYS, false);
    var response =
        assertionOnly.success(
            request(),
            AuthnRequestParserTest.SP,
            user,
            new EffectiveAccess(Set.of(), Set.of(), Set.of()),
            clock.instant());
    assertFalse(response.isSigned());
    assertTrue(response.getAssertions().getFirst().isSigned());
    assertTrue(
        assertionOnly
            .failure(request(), AuthnRequestParserTest.SP, StatusCode.NO_PASSIVE)
            .isSigned());
  }

  private Response success() {
    return factory.success(
        request(),
        AuthnRequestParserTest.SP,
        user,
        new EffectiveAccess(
            Set.of("Reader"), Set.of(new Entitlement("invoices:read")), Set.of("Finance")),
        clock.instant().minusSeconds(60));
  }

  private org.opensaml.saml.saml2.core.AuthnRequest request() {
    return new AuthnRequestParser(clock, AuthnRequestParserTest.SSO)
        .parse(AuthnRequestParserTest.post(AuthnRequestParserTest.request("_request", "")), false);
  }
}
