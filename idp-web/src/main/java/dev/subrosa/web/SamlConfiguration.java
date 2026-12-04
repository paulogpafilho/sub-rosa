package dev.subrosa.web;

import dev.subrosa.domain.KeyProvider;
import dev.subrosa.saml.AuthnRequestParser;
import dev.subrosa.saml.SamlMetadataFactory;
import dev.subrosa.saml.SamlResponseFactory;
import java.time.Clock;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(SamlProperties.class)
class SamlConfiguration {
  @Bean
  AuthnRequestParser authnRequestParser(Clock clock, IdpProperties properties) {
    return new AuthnRequestParser(clock, properties.issuer().toString() + "/saml/sso");
  }

  @Bean
  SamlMetadataFactory samlMetadataFactory(IdpProperties properties, KeyProvider keys) {
    return new SamlMetadataFactory(properties.issuer().toString(), keys);
  }

  @Bean
  SamlResponseFactory samlResponseFactory(
      Clock clock, IdpProperties issuer, KeyProvider keys, SamlProperties properties) {
    return new SamlResponseFactory(
        clock, issuer.issuer().toString(), keys, properties.signResponse());
  }
}
