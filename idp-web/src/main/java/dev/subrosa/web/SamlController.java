package dev.subrosa.web;

import dev.subrosa.domain.AccessResolver;
import dev.subrosa.domain.AuditEvent;
import dev.subrosa.domain.AuditLog;
import dev.subrosa.domain.SamlResponseStore;
import dev.subrosa.domain.SamlServiceProvider;
import dev.subrosa.domain.SamlServiceProviderRepository;
import dev.subrosa.domain.UserRepository;
import dev.subrosa.saml.AuthnRequestParser;
import dev.subrosa.saml.SamlMetadataFactory;
import dev.subrosa.saml.SamlResponseFactory;
import dev.subrosa.saml.SamlXml;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.Serializable;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.opensaml.saml.saml2.core.StatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.ResponseBody;

@Controller
class SamlController {
  static final String PENDING = "idp.saml.pending";
  private final SamlServiceProviderRepository providers;
  private final AuthnRequestParser parser;
  private final SamlMetadataFactory metadata;
  private final SamlResponseFactory responses;
  private final SamlResponseStore store;
  private final UserRepository users;
  private final AccessResolver access;
  private final AuditLog audit;
  private final Clock clock;

  SamlController(
      SamlServiceProviderRepository providers,
      AuthnRequestParser parser,
      SamlMetadataFactory metadata,
      SamlResponseFactory responses,
      SamlResponseStore store,
      UserRepository users,
      AccessResolver access,
      AuditLog audit,
      Clock clock) {
    this.providers = providers;
    this.parser = parser;
    this.metadata = metadata;
    this.responses = responses;
    this.store = store;
    this.users = users;
    this.access = access;
    this.audit = audit;
    this.clock = clock;
  }

  @GetMapping(value = "/saml/metadata", produces = "application/samlmetadata+xml")
  @ResponseBody
  ResponseEntity<String> metadata() {
    return ResponseEntity.ok().header("Cache-Control", "no-cache").body(metadata.create());
  }

  @RequestMapping(
      value = "/saml/sso",
      method = {RequestMethod.GET, RequestMethod.POST})
  String sso(
      HttpServletRequest request,
      HttpServletResponse response,
      Authentication authentication,
      Model model) {
    noStore(response);
    try {
      boolean redirect = "GET".equals(request.getMethod());
      if (!redirect
          && (request.getQueryString() != null
              || request.getContentType() == null
              || !MediaType.APPLICATION_FORM_URLENCODED.isCompatibleWith(
                  MediaType.parseMediaType(request.getContentType())))) {
        throw new IllegalArgumentException("Invalid binding");
      }
      var parameters = parameters(request);
      var encoded = parameters.get("SAMLRequest");
      var relay = parameters.get("RelayState");
      if (relay != null && relay.getBytes(StandardCharsets.UTF_8).length > 80) {
        throw new IllegalArgumentException("Invalid RelayState");
      }
      var message = parser.parse(encoded, redirect);
      if (message.getIssuer() == null) {
        throw new IllegalArgumentException("Missing issuer");
      }
      var sp =
          providers
              .findByEntityId(message.getIssuer().getValue())
              .orElseThrow(() -> new IllegalArgumentException("Unknown service provider"));
      var raw = redirect ? rawQuery(request.getQueryString()) : Map.<String, String>of();
      parser.validateTrust(message, sp, raw, redirect);
      return process(
          new Pending(encoded, redirect, new HashMap<>(raw), relay, sp.id(), sp.version()),
          message,
          sp,
          request,
          response,
          authentication,
          model,
          false);
    } catch (IllegalArgumentException | SamlResponseStore.ReplayedRequest exception) {
      return localError(response);
    }
  }

  @GetMapping("/saml/sso/resume")
  String resume(
      HttpServletRequest request,
      HttpServletResponse response,
      Authentication authentication,
      Model model) {
    noStore(response);
    var session = request.getSession(false);
    if (session == null || !(session.getAttribute(PENDING) instanceof Pending pending)) {
      return localError(response);
    }
    session.removeAttribute(PENDING);
    if (authentication == null) {
      return localError(response);
    }
    try {
      var message = parser.parse(pending.encoded(), pending.redirect());
      var sp = providers.findByEntityId(message.getIssuer().getValue()).orElseThrow();
      if (!sp.id().equals(pending.provider()) || !Objects.equals(sp.version(), pending.version())) {
        return localError(response);
      }
      parser.validateTrust(message, sp, pending.raw(), pending.redirect());
      return process(pending, message, sp, request, response, authentication, model, true);
    } catch (IllegalArgumentException
        | java.util.NoSuchElementException
        | SamlResponseStore.ReplayedRequest exception) {
      return localError(response);
    }
  }

  private String process(
      Pending pending,
      AuthnRequest message,
      SamlServiceProvider sp,
      HttpServletRequest request,
      HttpServletResponse response,
      Authentication authentication,
      Model model,
      boolean resumed) {
    try {
      parser.validateContent(message, sp);
    } catch (IllegalArgumentException exception) {
      return send(pending, message, sp, null, StatusCode.REQUEST_UNSUPPORTED, model, response);
    }
    var session = request.getSession(false);
    Instant authTime =
        session != null
                && session.getAttribute(AbsoluteSessionTimeoutFilter.AUTHENTICATED_AT)
                    instanceof Long timestamp
            ? Instant.ofEpochMilli(timestamp)
            : null;
    boolean login =
        authentication == null
            || authTime == null
            || (!resumed && Boolean.TRUE.equals(message.isForceAuthn()));
    if (login) {
      if (Boolean.TRUE.equals(message.isPassive())) {
        return send(pending, message, sp, null, StatusCode.NO_PASSIVE, model, response);
      }
      if (session != null) {
        session.invalidate();
      }
      SecurityContextHolder.clearContext();
      request.getSession().setAttribute(PENDING, pending);
      return "redirect:/login";
    }
    var subject = UUID.fromString(authentication.getName());
    try {
      var user =
          users.findById(subject).orElseThrow(() -> new IllegalArgumentException("User missing"));
      var effective = access.resolve(subject, sp.applicationId());
      // Build and audit inside the same transaction as the unique replay claim.
      var xml =
          store.once(
              sp.id(),
              message.getID(),
              clock.instant().plusSeconds(330),
              () -> {
                org.opensaml.saml.saml2.core.Response signed;
                AuditEvent.Type type;
                try {
                  signed = responses.success(message, sp, user, effective, authTime);
                  type = AuditEvent.Type.SAML_RESPONSE_ISSUED;
                } catch (IllegalArgumentException exception) {
                  signed = responses.failure(message, sp, StatusCode.AUTHN_FAILED);
                  type = AuditEvent.Type.SAML_RESPONSE_DENIED;
                }
                audit.append(
                    new AuditEvent(clock.instant(), type, subject.toString(), "saml:" + sp.id()));
                return SamlXml.write(signed);
              });
      return form(pending, sp, xml, model, response);
    } catch (IllegalArgumentException exception) {
      return send(pending, message, sp, subject, StatusCode.AUTHN_FAILED, model, response);
    }
  }

  private String send(
      Pending pending,
      AuthnRequest message,
      SamlServiceProvider sp,
      UUID subject,
      String status,
      Model model,
      HttpServletResponse response) {
    var xml =
        store.once(
            sp.id(),
            message.getID(),
            clock.instant().plusSeconds(330),
            () -> {
              var signed = responses.failure(message, sp, status);
              audit.append(
                  new AuditEvent(
                      clock.instant(),
                      AuditEvent.Type.SAML_RESPONSE_DENIED,
                      subject == null ? "anonymous" : subject.toString(),
                      "saml:" + sp.id()));
              return SamlXml.write(signed);
            });
    return form(pending, sp, xml, model, response);
  }

  private static String form(
      Pending pending,
      SamlServiceProvider sp,
      String xml,
      Model model,
      HttpServletResponse response) {
    var nonce = UUID.randomUUID().toString();
    var acs = URI.create(sp.acsUrl());
    var origin = acs.getScheme() + "://" + acs.getRawAuthority();
    response.setHeader(
        "Content-Security-Policy",
        "default-src 'none'; base-uri 'none';"
            + " frame-ancestors 'none'; form-action "
            + origin
            + "; script-src 'nonce-"
            + nonce
            + "'");
    model.addAttribute("acs", sp.acsUrl());
    model.addAttribute(
        "samlResponse", Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8)));
    model.addAttribute("relayState", pending.relay());
    model.addAttribute("nonce", nonce);
    return "saml-post";
  }

  private static Map<String, String> parameters(HttpServletRequest request) {
    var result = new HashMap<String, String>();
    if (request.getParameterMap().size() > 4) {
      throw new IllegalArgumentException("Too many SAML parameters");
    }
    request
        .getParameterMap()
        .forEach(
            (name, values) -> {
              if (!java.util.Set.of("SAMLRequest", "RelayState", "SigAlg", "Signature")
                      .contains(name)
                  || values.length != 1
                  || values[0].length() > 90000) {
                throw new IllegalArgumentException("Invalid SAML parameters");
              }
              result.put(name, values[0]);
            });
    if (!"GET".equals(request.getMethod())
        && (result.containsKey("SigAlg") || result.containsKey("Signature"))) {
      throw new IllegalArgumentException("POST requires an XML signature");
    }
    return result;
  }

  private static Map<String, String> rawQuery(String query) {
    if (query == null || query.length() > 280000) {
      throw new IllegalArgumentException("Invalid query size");
    }
    var result = new HashMap<String, String>();
    for (var part : query.split("&", -1)) {
      var pair = part.split("=", 2);
      if (pair.length != 2
          || result.putIfAbsent(URLDecoder.decode(pair[0], StandardCharsets.UTF_8), pair[1])
              != null) {
        throw new IllegalArgumentException("Duplicate query parameter");
      }
    }
    return result;
  }

  private static void noStore(HttpServletResponse response) {
    response.setHeader("Cache-Control", "no-store");
    response.setHeader("Pragma", "no-cache");
    response.setHeader("Referrer-Policy", "no-referrer");
  }

  private static String localError(HttpServletResponse response) {
    response.setStatus(400);
    return "saml-error";
  }

  private record Pending(
      String encoded,
      boolean redirect,
      Map<String, String> raw,
      String relay,
      UUID provider,
      Long version)
      implements Serializable {
    @Override
    public String toString() {
      return "Pending[SAML request]";
    }
  }
}
