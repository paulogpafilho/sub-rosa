package dev.subrosa.domain;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/** Explicit, versioned SAML trust registration with local public certificate material. */
public record SamlServiceProvider(
    UUID id,
    UUID applicationId,
    String entityId,
    String acsUrl,
    String nameIdFormat,
    String signingCertificate,
    boolean signedRequests,
    Map<String, String> attributes,
    Long version) {
  private static final Set<String> CLAIMS =
      Set.of("uid", "email", "displayName", "groups", "roles", "entitlements");

  /**
   * Validates absolute identifiers, exact HTTP callback, NameID and public certificate material.
   */
  public SamlServiceProvider {
    Objects.requireNonNull(id);
    Objects.requireNonNull(applicationId);
    validateUri(entityId, false);
    validateUri(acsUrl, true);
    if (!Set.of("persistent", "emailAddress", "unspecified").contains(nameIdFormat)) {
      throw new IllegalArgumentException("Unsupported NameID format");
    }
    signingCertificate =
        signingCertificate == null || signingCertificate.isBlank() ? null : signingCertificate;
    if (signedRequests && signingCertificate == null) {
      throw new IllegalArgumentException("Signed requests require an SP signing certificate");
    }
    if (signingCertificate != null) {
      validateCertificate(signingCertificate);
    }
    attributes = Map.copyOf(attributes);
    if (!CLAIMS.containsAll(attributes.keySet())
        || attributes.values().stream()
            .anyMatch(value -> !value.matches("[A-Za-z_][A-Za-z0-9_.:-]{0,199}"))
        || attributes.values().stream().distinct().count() != attributes.size()) {
      throw new IllegalArgumentException("Use unique attribute names and supported claims");
    }
    if (version != null && version < 0) {
      throw new IllegalArgumentException("Invalid version");
    }
  }

  private static void validateUri(String value, boolean callback) {
    if (value == null || value.isBlank() || value.length() > 2000) {
      throw new IllegalArgumentException("An absolute identifier or callback is required");
    }
    var uri = URI.create(value);
    if (!uri.isAbsolute() || uri.getRawFragment() != null || uri.getRawUserInfo() != null) {
      throw new IllegalArgumentException("Invalid SAML identifier or callback");
    }
    if (callback
        && (uri.getHost() == null
            || !("https".equals(uri.getScheme()) || "http".equals(uri.getScheme())))) {
      throw new IllegalArgumentException("The ACS must be an absolute HTTP or HTTPS URL");
    }
  }

  private static void validateCertificate(String pem) {
    if (pem.length() > 16000
        || !pem.trim()
            .matches(
                "(?s)-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\\s]+-----END CERTIFICATE-----")) {
      throw new IllegalArgumentException("Provide one public X.509 PEM certificate");
    }
    try {
      CertificateFactory.getInstance("X.509")
          .generateCertificate(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
    } catch (CertificateException exception) {
      throw new IllegalArgumentException("Invalid public X.509 certificate");
    }
  }
}
