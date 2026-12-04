package dev.subrosa.saml;

import dev.subrosa.domain.KeyProvider;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.opensaml.saml.saml2.metadata.EntityDescriptor;
import org.opensaml.saml.saml2.metadata.IDPSSODescriptor;
import org.opensaml.saml.saml2.metadata.KeyDescriptor;
import org.opensaml.saml.saml2.metadata.NameIDFormat;
import org.opensaml.saml.saml2.metadata.SingleSignOnService;
import org.opensaml.security.credential.UsageType;
import org.opensaml.xmlsec.keyinfo.KeyInfoSupport;
import org.opensaml.xmlsec.signature.KeyInfo;

/** Publishes local signing certificates and exactly the supported SAML browser bindings. */
public final class SamlMetadataFactory {
  private final String issuer;
  private final KeyProvider keys;

  /** Uses the public issuer as the entity ID and the managed public certificate history. */
  public SamlMetadataFactory(String issuer, KeyProvider keys) {
    this.issuer = issuer;
    this.keys = keys;
  }

  /** Produces IdP metadata containing no private material or unsupported logout endpoint. */
  public String create() {
    EntityDescriptor entity = SamlXml.build(EntityDescriptor.DEFAULT_ELEMENT_NAME);
    entity.setEntityID(issuer);
    IDPSSODescriptor idp = SamlXml.build(IDPSSODescriptor.DEFAULT_ELEMENT_NAME);
    idp.addSupportedProtocol(SAMLConstants.SAML20P_NS);
    idp.setWantAuthnRequestsSigned(false);
    for (var key : keys.verificationKeys()) {
      KeyDescriptor descriptor = SamlXml.build(KeyDescriptor.DEFAULT_ELEMENT_NAME);
      descriptor.setUse(UsageType.SIGNING);
      KeyInfo info = SamlXml.build(KeyInfo.DEFAULT_ELEMENT_NAME);
      try {
        KeyInfoSupport.addCertificate(info, AuthnRequestParser.certificate(key.certificatePem()));
      } catch (java.security.cert.CertificateEncodingException exception) {
        throw new IllegalStateException("Cannot publish signing certificate");
      }
      descriptor.setKeyInfo(info);
      idp.getKeyDescriptors().add(descriptor);
    }
    for (var format : new String[] {"persistent", "emailAddress", "unspecified"}) {
      NameIDFormat value = SamlXml.build(NameIDFormat.DEFAULT_ELEMENT_NAME);
      value.setURI(AuthnRequestParser.nameIdFormat(format));
      idp.getNameIDFormats().add(value);
    }
    for (var binding :
        new String[] {
          SAMLConstants.SAML2_REDIRECT_BINDING_URI, SAMLConstants.SAML2_POST_BINDING_URI
        }) {
      SingleSignOnService endpoint = SamlXml.build(SingleSignOnService.DEFAULT_ELEMENT_NAME);
      endpoint.setBinding(binding);
      endpoint.setLocation(issuer + "/saml/sso");
      idp.getSingleSignOnServices().add(endpoint);
    }
    entity.getRoleDescriptors().add(idp);
    return SamlXml.write(entity);
  }
}
