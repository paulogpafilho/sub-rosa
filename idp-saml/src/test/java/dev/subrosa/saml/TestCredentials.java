package dev.subrosa.saml;

import java.security.KeyPair;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.util.Base64;

final class TestCredentials {
  static String certificate() {
    try {
      return "-----BEGIN CERTIFICATE-----\n"
          + Base64.getMimeEncoder(64, new byte[] {'\n'})
              .encodeToString(store().getCertificate("saml-test").getEncoded())
          + "\n-----END CERTIFICATE-----\n";
    } catch (Exception exception) {
      throw new IllegalStateException(exception);
    }
  }

  static KeyPair keyPair() {
    try {
      var store = store();
      return new KeyPair(
          store.getCertificate("saml-test").getPublicKey(),
          (PrivateKey) store.getKey("saml-test", "test-fixture-password".toCharArray()));
    } catch (Exception exception) {
      throw new IllegalStateException(exception);
    }
  }

  private static KeyStore store() throws Exception {
    var store = KeyStore.getInstance("PKCS12");
    try (var input = TestCredentials.class.getResourceAsStream("/saml-test.p12")) {
      store.load(input, "test-fixture-password".toCharArray());
    }
    return store;
  }
}
