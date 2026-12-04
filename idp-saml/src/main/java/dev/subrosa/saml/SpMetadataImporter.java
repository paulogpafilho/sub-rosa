package dev.subrosa.saml;

import dev.subrosa.domain.SamlServiceProvider;
import java.security.cert.CertificateEncodingException;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.opensaml.saml.saml2.metadata.EntityDescriptor;
import org.opensaml.saml.saml2.metadata.NameIDFormat;
import org.opensaml.security.credential.UsageType;

/** Imports one explicit SP descriptor from an administrator-supplied, bounded XML upload. */
public final class SpMetadataImporter {
  /**
   * Extracts a single POST callback and local public signing certificate without network access.
   */
  public Registration read(byte[] xml) {
    if (!(SamlXml.read(xml) instanceof EntityDescriptor entity)
        || entity.getRoleDescriptors().size() != 1) {
      throw new IllegalArgumentException("Upload one SP EntityDescriptor");
    }
    var sp = entity.getSPSSODescriptor(SAMLConstants.SAML20P_NS);
    if (sp == null
        || sp.getAssertionConsumerServices().size() != 1
        || !SAMLConstants.SAML2_POST_BINDING_URI.equals(
            sp.getAssertionConsumerServices().getFirst().getBinding())) {
      throw new IllegalArgumentException("Metadata must contain exactly one HTTP-POST ACS");
    }
    String format = "persistent";
    if (!sp.getNameIDFormats().isEmpty()) {
      format = supportedFormat(sp.getNameIDFormats().getFirst());
    }
    String certificate = null;
    for (var key : sp.getKeyDescriptors()) {
      if (key.getUse() == UsageType.ENCRYPTION) {
        continue;
      }
      if (certificate != null
          || key.getKeyInfo() == null
          || key.getKeyInfo().getX509Datas().size() != 1
          || key.getKeyInfo().getX509Datas().getFirst().getX509Certificates().size() != 1
          || !key.getKeyInfo().getRetrievalMethods().isEmpty()) {
        throw new IllegalArgumentException(
            "Metadata must contain one explicit signing certificate");
      }
      var value =
          key.getKeyInfo().getX509Datas().getFirst().getX509Certificates().getFirst().getValue();
      certificate = "-----BEGIN CERTIFICATE-----\n" + value + "\n-----END CERTIFICATE-----\n";
      try {
        certificate =
            "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder(64, new byte[] {'\n'})
                    .encodeToString(AuthnRequestParser.certificate(certificate).getEncoded())
                + "\n-----END CERTIFICATE-----\n";
      } catch (CertificateEncodingException exception) {
        throw new IllegalArgumentException("Invalid signing certificate");
      }
    }
    var result =
        new Registration(
            entity.getEntityID(),
            sp.getAssertionConsumerServices().getFirst().getLocation(),
            format,
            certificate,
            Boolean.TRUE.equals(sp.isAuthnRequestsSigned()));
    // Apply the same URI, certificate and NameID rules as manual registration.
    new SamlServiceProvider(
        UUID.randomUUID(),
        UUID.randomUUID(),
        result.entityId(),
        result.acsUrl(),
        result.nameIdFormat(),
        result.signingCertificate(),
        result.signedRequests(),
        Map.of(),
        null);
    return result;
  }

  private static String supportedFormat(NameIDFormat format) {
    for (var value : new String[] {"persistent", "emailAddress", "unspecified"}) {
      if (AuthnRequestParser.nameIdFormat(value).equals(format.getURI())) {
        return value;
      }
    }
    throw new IllegalArgumentException("Unsupported metadata NameID format");
  }

  /** Validated protocol fields to review before saving an explicit application registration. */
  public record Registration(
      String entityId,
      String acsUrl,
      String nameIdFormat,
      String signingCertificate,
      boolean signedRequests) {}
}
