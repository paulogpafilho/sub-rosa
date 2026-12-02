package dev.subrosa.web;

import dev.subrosa.domain.AccessResolver;
import java.util.UUID;
import java.util.function.Supplier;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

final class AdminAuthorization implements AuthorizationManager<RequestAuthorizationContext> {
  private static final UUID APPLICATION = UUID.fromString("00000000-0000-0000-0000-000000000001");
  private final AccessResolver access;

  AdminAuthorization(AccessResolver access) {
    this.access = access;
  }

  @Override
  public AuthorizationDecision authorize(
      Supplier<? extends Authentication> authentication, RequestAuthorizationContext context) {
    var subject = authentication.get();
    if (subject == null
        || !subject.isAuthenticated()
        || subject instanceof AnonymousAuthenticationToken) {
      return new AuthorizationDecision(false);
    }
    try {
      return new AuthorizationDecision(
          access
              .resolve(UUID.fromString(subject.getName()), APPLICATION)
              .roles()
              .contains("IDP_ADMIN"));
    } catch (IllegalArgumentException exception) {
      // Malformed subjects and missing/disabled users have no console access.
      return new AuthorizationDecision(false);
    }
  }
}
