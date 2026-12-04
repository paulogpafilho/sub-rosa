package dev.subrosa.web;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.ConfigDataApplicationContextInitializer;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;

class SamlPropertiesTest {
  private final ApplicationContextRunner context =
      new ApplicationContextRunner()
          .withInitializer(new ConfigDataApplicationContextInitializer())
          .withUserConfiguration(PropertiesConfiguration.class);

  @Test
  void deploymentVariableCanDisableOnlyTheEnclosingResponseSignature() {
    context
        .withPropertyValues("IDP_SAML_SIGN_RESPONSE=false")
        .run(
            application ->
                assertThat(application.getBean(SamlProperties.class).signResponse()).isFalse());
  }

  @Test
  void deploymentVariableCanExplicitlyEnableResponseSignatures() {
    context
        .withPropertyValues("IDP_SAML_SIGN_RESPONSE=true")
        .run(
            application ->
                assertThat(application.getBean(SamlProperties.class).signResponse()).isTrue());
  }

  @Configuration(proxyBeanMethods = false)
  @EnableConfigurationProperties(SamlProperties.class)
  static class PropertiesConfiguration {}
}
