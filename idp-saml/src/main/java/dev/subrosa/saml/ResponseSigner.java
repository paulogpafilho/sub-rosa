package dev.subrosa.saml;

import dev.subrosa.domain.KeyProvider;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.common.SAMLObjectContentReference;
import org.opensaml.saml.common.SignableSAMLObject;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.security.credential.BasicCredential;
import org.opensaml.xmlsec.keyinfo.KeyInfoSupport;
import org.opensaml.xmlsec.signature.KeyInfo;
import org.opensaml.xmlsec.signature.Signature;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import org.opensaml.xmlsec.signature.support.Signer;

/** Signs assertions and their enclosing responses using OpenSAML's XML signature implementation. */
public final class ResponseSigner {
  private final KeyProvider keys;

  /** Uses the same locally managed RSA signing credentials as OIDC. */
  public ResponseSigner(KeyProvider keys) {
    this.keys = keys;
  }

  /** Always signs assertions; signs the response when requested and for every error response. */
  public void sign(Response response, boolean signResponse) {
    var credentials = keys.activeSigningKey();
    var credential = new BasicCredential(credentials.publicKey(), credentials.privateKey());
    var certificate =
        keys.verificationKeys().stream()
            .filter(key -> key.kid().equals(credentials.kid()))
            .findFirst()
            .orElseThrow(() -> new IllegalStateException("Active certificate unavailable"));
    try {
      for (var assertion : response.getAssertions()) {
        prepare(assertion, credential, certificate.certificatePem());
      }
      if (signResponse || response.getAssertions().isEmpty()) {
        prepare(response, credential, certificate.certificatePem());
      }
      XMLObjectSupport.marshall(response);
      for (var assertion : response.getAssertions()) {
        Signer.signObject(assertion.getSignature());
      }
      if (response.isSigned()) {
        Signer.signObject(response.getSignature());
      }
    } catch (Exception exception) {
      throw new IllegalStateException("Cannot sign SAML response");
    }
  }

  private static void prepare(SignableSAMLObject value, BasicCredential credential, String pem)
      throws java.security.cert.CertificateEncodingException {
    Signature signature = SamlXml.build(Signature.DEFAULT_ELEMENT_NAME);
    signature.setSigningCredential(credential);
    signature.setSignatureAlgorithm(SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256);
    signature.setCanonicalizationAlgorithm(SignatureConstants.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);
    KeyInfo info = SamlXml.build(KeyInfo.DEFAULT_ELEMENT_NAME);
    KeyInfoSupport.addCertificate(info, AuthnRequestParser.certificate(pem));
    signature.setKeyInfo(info);
    value.setSignature(signature);
    ((SAMLObjectContentReference) signature.getContentReferences().getFirst())
        .setDigestAlgorithm(SignatureConstants.ALGO_ID_DIGEST_SHA256);
  }
}
