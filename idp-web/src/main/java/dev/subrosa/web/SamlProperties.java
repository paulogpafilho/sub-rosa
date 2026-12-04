package dev.subrosa.web;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/** Minimal protocol configuration; assertion signatures cannot be disabled. */
@ConfigurationProperties("idp.saml")
public record SamlProperties(@DefaultValue("true") boolean signResponse) {}
