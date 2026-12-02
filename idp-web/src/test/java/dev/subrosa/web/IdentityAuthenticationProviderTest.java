package dev.subrosa.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.subrosa.domain.AuditEvent;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.web.authentication.WebAuthenticationDetails;

class IdentityAuthenticationProviderTest {
  @Test
  void throttledLoginIsAuditedWithoutReadingSubmittedCredentials() {
    var clock = Clock.fixed(Instant.EPOCH, ZoneOffset.UTC);
    var throttle = new IpLoginThrottle(1, Duration.ofMinutes(1), 10, clock);
    // A blocked request must never reach the authentication service.
    var servlet = new MockHttpServletRequest();
    servlet.setRemoteAddr("127.0.0.1");
    assertThat(throttle.allow("127.0.0.1")).isTrue();
    var request = UsernamePasswordAuthenticationToken.unauthenticated("untrusted-name", "secret");
    request.setDetails(new WebAuthenticationDetails(servlet));
    var events = new ArrayList<AuditEvent>();
    var provider = new IdentityAuthenticationProvider(null, throttle, events::add, clock);
    assertThatThrownBy(() -> provider.authenticate(request))
        .isInstanceOf(BadCredentialsException.class);
    assertThat(events)
        .containsExactly(
            new AuditEvent(Instant.EPOCH, AuditEvent.Type.LOGIN_FAILED, "anonymous", "anonymous"));
  }
}
