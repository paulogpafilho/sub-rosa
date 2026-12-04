package dev.subrosa.saml;

import dev.subrosa.domain.SamlServiceProvider;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.util.Base64;
import java.util.Map;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;
import org.opensaml.saml.common.SAMLVersion;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.opensaml.saml.saml2.core.NameID;
import org.opensaml.saml.security.impl.SAMLSignatureProfileValidator;
import org.opensaml.security.x509.BasicX509Credential;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import org.opensaml.xmlsec.signature.support.SignatureValidator;

/** Decodes and validates registered SP authentication requests without a web framework. */
public final class AuthnRequestParser {
  private final Clock clock;
  private final String destination;

  /** Uses a deterministic clock and the externally visible SSO endpoint. */
  public AuthnRequestParser(Clock clock, String destination) {
    this.clock = clock;
    this.destination = destination;
  }

  /** Decodes POST base64 or Redirect base64/raw DEFLATE with a strict output limit. */
  public AuthnRequest parse(String encoded, boolean redirect) {
    if (encoded == null || encoded.length() > 90000) {
      throw new IllegalArgumentException("Invalid SAML request size");
    }
    try {
      var bytes = Base64.getDecoder().decode(encoded);
      if (redirect) {
        var inflater = new Inflater(true);
        try (var input = new InflaterInputStream(new ByteArrayInputStream(bytes), inflater)) {
          bytes = input.readNBytes(SamlXml.MAX_BYTES + 1);
          if (!inflater.finished() || inflater.getRemaining() != 0) {
            throw new IllegalArgumentException("Invalid compressed request");
          }
        } finally {
          inflater.end();
        }
      }
      if (!(SamlXml.read(bytes) instanceof AuthnRequest request)) {
        throw new IllegalArgumentException("Expected AuthnRequest");
      }
      var root = request.getDOM();
      if (root.getElementsByTagNameNS(SAMLConstants.SAML20_NS, "Issuer").getLength() != 1
          || root.getElementsByTagNameNS(SAMLConstants.SAML20P_NS, "AuthnRequest").getLength() != 0
          || root.getElementsByTagNameNS(SignatureConstants.XMLSIG_NS, "Signature").getLength()
              > 1) {
        throw new IllegalArgumentException("Ambiguous request");
      }
      return request;
    } catch (Exception exception) {
      throw new IllegalArgumentException("Invalid SAML request");
    }
  }

  /** Validates callback trust first, then the supported request semantics. */
  public void validate(
      AuthnRequest request,
      SamlServiceProvider sp,
      Map<String, String> rawQuery,
      boolean redirect) {
    validateTrust(request, sp, rawQuery, redirect);
    validateContent(request, sp);
  }

  /** Establishes the exact recipient and verifies any supplied or required signature. */
  public void validateTrust(
      AuthnRequest request,
      SamlServiceProvider sp,
      Map<String, String> rawQuery,
      boolean redirect) {
    if (request.getIssuer() == null
        || !sp.entityId().equals(request.getIssuer().getValue())
        || !sp.acsUrl().equals(request.getAssertionConsumerServiceURL())
        || !destination.equals(request.getDestination())
        || request.getID() == null
        || !request.getID().matches("[A-Za-z_][A-Za-z0-9_.-]{0,199}")) {
      throw new IllegalArgumentException("Untrusted SAML request");
    }
    try {
      if (redirect) {
        if (request.isSigned()) {
          throw new IllegalArgumentException("Redirect uses query signatures");
        }
        if (!rawQuery.containsKey("Signature") && !rawQuery.containsKey("SigAlg")) {
          if (sp.signedRequests()) {
            throw new IllegalArgumentException("Signature required");
          }
          return;
        }
        var algorithm = decode(rawQuery.get("SigAlg"));
        if (!SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256.equals(algorithm)
            || !rawQuery.containsKey("SAMLRequest")) {
          throw new IllegalArgumentException("Unsupported signature algorithm");
        }
        var input =
            "SAMLRequest="
                + rawQuery.get("SAMLRequest")
                + (rawQuery.containsKey("RelayState")
                    ? "&RelayState=" + rawQuery.get("RelayState")
                    : "")
                + "&SigAlg="
                + rawQuery.get("SigAlg");
        var verifier = java.security.Signature.getInstance("SHA256withRSA");
        verifier.initVerify(certificate(sp.signingCertificate()).getPublicKey());
        verifier.update(input.getBytes(StandardCharsets.US_ASCII));
        if (!verifier.verify(Base64.getDecoder().decode(decode(rawQuery.get("Signature"))))) {
          throw new IllegalArgumentException("Invalid request signature");
        }
      } else if (request.isSigned()) {
        var signature = request.getSignature();
        if (!SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256.equals(
                signature.getSignatureAlgorithm())
            || !SignatureConstants.ALGO_ID_C14N_EXCL_OMIT_COMMENTS.equals(
                signature.getCanonicalizationAlgorithm())) {
          throw new IllegalArgumentException("Unsupported signature algorithm");
        }
        var digests =
            signature.getDOM().getElementsByTagNameNS(SignatureConstants.XMLSIG_NS, "DigestMethod");
        if (digests.getLength() != 1
            || !SignatureConstants.ALGO_ID_DIGEST_SHA256.equals(
                ((org.w3c.dom.Element) digests.item(0)).getAttribute("Algorithm"))) {
          throw new IllegalArgumentException("Unsupported digest algorithm");
        }
        new SAMLSignatureProfileValidator().validate(signature);
        SignatureValidator.validate(
            signature, new BasicX509Credential(certificate(sp.signingCertificate())));
      } else if (sp.signedRequests()) {
        throw new IllegalArgumentException("Signature required");
      }
    } catch (Exception exception) {
      throw new IllegalArgumentException("Invalid request signature");
    }
  }

  /** Rejects stale messages and request features that this IdP cannot faithfully satisfy. */
  public void validateContent(AuthnRequest request, SamlServiceProvider sp) {
    var now = clock.instant();
    if (!SAMLVersion.VERSION_20.equals(request.getVersion())
        || request.getIssueInstant() == null
        || !request.getIssueInstant().isAfter(now.minusSeconds(300))
        || request.getIssueInstant().isAfter(now.plusSeconds(30))
        || (request.getProtocolBinding() != null
            && !SAMLConstants.SAML2_POST_BINDING_URI.equals(request.getProtocolBinding()))
        || request.getAssertionConsumerServiceIndex() != null
        || request.getAttributeConsumingServiceIndex() != null
        || request.getSubject() != null
        || request.getConditions() != null
        || request.getRequestedAuthnContext() != null
        || request.getScoping() != null
        || request.getExtensions() != null) {
      throw new IllegalArgumentException("Unsupported or expired SAML request");
    }
    var policy = request.getNameIDPolicy();
    if (policy != null
        && ((policy.getFormat() != null
                && !NameID.UNSPECIFIED.equals(policy.getFormat())
                && !nameIdFormat(sp.nameIdFormat()).equals(policy.getFormat()))
            || policy.getSPNameQualifier() != null)) {
      throw new IllegalArgumentException("Unsupported NameID policy");
    }
  }

  /** Resolves the three explicitly supported registration formats. */
  public static String nameIdFormat(String format) {
    return switch (format) {
      case "persistent" -> NameID.PERSISTENT;
      case "emailAddress" -> NameID.EMAIL;
      case "unspecified" -> NameID.UNSPECIFIED;
      default -> throw new IllegalArgumentException("Unsupported NameID format");
    };
  }

  /** Parses local public material; never follows KeyInfo URLs or trusts embedded certificates. */
  public static X509Certificate certificate(String pem) {
    try {
      return (X509Certificate)
          CertificateFactory.getInstance("X.509")
              .generateCertificate(
                  new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
    } catch (Exception exception) {
      throw new IllegalArgumentException("Invalid registered signing certificate");
    }
  }

  private static String decode(String raw) {
    return java.net.URLDecoder.decode(raw, StandardCharsets.UTF_8);
  }
}
