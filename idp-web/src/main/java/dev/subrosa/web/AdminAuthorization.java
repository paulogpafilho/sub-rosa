package dev.subrosa.web;

import dev.subrosa.domain.AccessResolver;
import dev.subrosa.domain.AuditEvent;
import dev.subrosa.domain.AuditLog;
import java.time.Clock;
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
  private final AuditLog audit;
  private final Clock clock;

  AdminAuthorization(AccessResolver access, AuditLog audit, Clock clock) {
    this.access = access;
    this.audit = audit;
    this.clock = clock;
  }

  @Override
  public AuthorizationDecision authorize(
      Supplier<? extends Authentication> authentication, RequestAuthorizationContext context) {
    var subject = authentication.get();
    if (subject == null
        || !subject.isAuthenticated()
        || subject instanceof AnonymousAuthenticationToken) {
      return decision(false, "anonymous");
    }
    try {
      var id = UUID.fromString(subject.getName());
      return decision(access.resolve(id, APPLICATION).roles().contains("IDP_ADMIN"), "user:" + id);
    } catch (IllegalArgumentException exception) {
      // Malformed subjects and missing/disabled users have no console access.
      return decision(false, "anonymous");
    }
  }

  private AuthorizationDecision decision(boolean granted, String actor) {
    audit.append(
        new AuditEvent(
            clock.instant(),
            granted ? AuditEvent.Type.ADMIN_ACCESS_GRANTED : AuditEvent.Type.ADMIN_ACCESS_DENIED,
            actor,
            "application:" + APPLICATION));
    return new AuthorizationDecision(granted);
  }
}
