package dev.subrosa.web;

import dev.subrosa.domain.AccessResolver;
import dev.subrosa.domain.AuditLog;
import dev.subrosa.domain.AuthenticationService;
import jakarta.servlet.DispatcherType;
import java.time.Clock;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.security.web.header.writers.StaticHeadersWriter;

@Configuration(proxyBeanMethods = false)
class SecurityConfiguration {

  @Bean
  SecurityFilterChain securityFilterChain(
      HttpSecurity http,
      Environment environment,
      IdpProperties properties,
      AuthenticationService authentication,
      IpLoginThrottle throttle,
      Clock clock,
      IdentityProperties identity,
      AccessResolver access,
      AuditLog audit)
      throws Exception {
    if (!environment.acceptsProfiles(Profiles.of("dev"))) {
      if (!"https".equals(properties.issuer().getScheme())) {
        throw new IllegalArgumentException("An HTTPS issuer is required outside the dev profile");
      }
      http.redirectToHttps(Customizer.withDefaults());
    }
    http.authenticationProvider(
        new IdentityAuthenticationProvider(authentication, throttle, audit, clock));
    http.cors(Customizer.withDefaults());
    http.headers(
        headers ->
            headers
                .addHeaderWriter(
                    new StaticHeadersWriter(
                        "Content-Security-Policy",
                        "default-src 'none'; base-uri 'none';"
                            + " frame-ancestors 'none'; form-action 'self'"))
                .referrerPolicy(
                    policy ->
                        policy.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER)));
    http.csrf(csrf -> csrf.ignoringRequestMatchers("/oauth2/token", "/userinfo", "/saml/sso"));
    http.authorizeHttpRequests(
        requests ->
            requests
                .dispatcherTypeMatchers(DispatcherType.ERROR)
                .permitAll()
                .requestMatchers(
                    HttpMethod.GET,
                    "/actuator/health",
                    "/login",
                    "/oauth2/jwks",
                    "/oauth2/authorize",
                    "/oauth2/authorize/resume",
                    "/userinfo",
                    "/saml/metadata",
                    "/saml/sso",
                    "/saml/sso/resume",
                    "/.well-known/openid-configuration")
                .permitAll()
                .requestMatchers(
                    HttpMethod.POST, "/oauth2/authorize", "/oauth2/token", "/userinfo", "/saml/sso")
                .permitAll()
                .requestMatchers(HttpMethod.POST, "/login", "/logout")
                .permitAll()
                .requestMatchers(HttpMethod.GET, "/")
                .authenticated()
                .requestMatchers("/admin", "/admin/**")
                .access(new AdminAuthorization(access, audit, clock))
                .anyRequest()
                .denyAll());
    http.formLogin(
        form ->
            form.loginPage("/login")
                .failureUrl("/login?error")
                .successHandler(
                    (request, response, result) -> {
                      request
                          .getSession()
                          .setAttribute(
                              AbsoluteSessionTimeoutFilter.AUTHENTICATED_AT, clock.millis());
                      response.sendRedirect(
                          request.getContextPath()
                              + (request.getSession().getAttribute(SamlController.PENDING) != null
                                  ? "/saml/sso/resume"
                                  : request.getSession().getAttribute(OAuthController.PENDING)
                                          != null
                                      ? "/oauth2/authorize/resume"
                                      : "/"));
                    }));
    http.logout(
        logout ->
            logout
                .logoutSuccessUrl("/login?logout")
                .invalidateHttpSession(true)
                .clearAuthentication(true)
                .deleteCookies("SESSION"));
    http.sessionManagement(
        session -> session.sessionFixation(fixation -> fixation.changeSessionId()));
    http.addFilterBefore(
        new AbsoluteSessionTimeoutFilter(clock, identity.sessionAbsoluteTimeout()),
        UsernamePasswordAuthenticationFilter.class);
    http.requestCache(cache -> cache.disable());
    return http.build();
  }
}
