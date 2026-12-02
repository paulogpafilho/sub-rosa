package dev.subrosa.web;

import dev.subrosa.domain.AuditEvent;
import dev.subrosa.domain.AuditLog;
import dev.subrosa.domain.AuthenticationService;
import java.time.Clock;
import java.util.List;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.WebAuthenticationDetails;

final class IdentityAuthenticationProvider implements AuthenticationProvider {
  private final AuthenticationService authentication;
  private final IpLoginThrottle throttle;
  private final AuditLog audit;
  private final Clock clock;

  IdentityAuthenticationProvider(
      AuthenticationService authentication, IpLoginThrottle throttle, AuditLog audit, Clock clock) {
    this.authentication = authentication;
    this.throttle = throttle;
    this.audit = audit;
    this.clock = clock;
  }

  @Override
  public Authentication authenticate(Authentication request) {
    if (!(request.getDetails() instanceof WebAuthenticationDetails details)
        || !throttle.allow(details.getRemoteAddress())) {
      audit.append(
          new AuditEvent(clock.instant(), AuditEvent.Type.LOGIN_FAILED, "anonymous", "anonymous"));
      throw new BadCredentialsException("Invalid credentials");
    }
    var user =
        authentication
            .authenticate(request.getName(), (String) request.getCredentials())
            .orElseThrow(() -> new BadCredentialsException("Invalid credentials"));
    // Store only an immutable subject identifier in the distributed session, never
    // a hash/entity.
    return UsernamePasswordAuthenticationToken.authenticated(user.id().toString(), null, List.of());
  }

  @Override
  public boolean supports(Class<?> type) {
    return UsernamePasswordAuthenticationToken.class.isAssignableFrom(type);
  }
}
