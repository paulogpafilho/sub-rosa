package dev.subrosa.saml;

import dev.subrosa.domain.ClaimsMapper;
import dev.subrosa.domain.EffectiveAccess;
import dev.subrosa.domain.KeyProvider;
import dev.subrosa.domain.SamlServiceProvider;
import dev.subrosa.domain.User;
import java.time.Clock;
import java.time.Instant;
import java.util.Collection;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.opensaml.core.xml.schema.XSString;
import org.opensaml.core.xml.schema.impl.XSStringBuilder;
import org.opensaml.saml.common.SAMLVersion;
import org.opensaml.saml.saml2.core.Assertion;
import org.opensaml.saml.saml2.core.Attribute;
import org.opensaml.saml.saml2.core.AttributeStatement;
import org.opensaml.saml.saml2.core.AttributeValue;
import org.opensaml.saml.saml2.core.Audience;
import org.opensaml.saml.saml2.core.AudienceRestriction;
import org.opensaml.saml.saml2.core.AuthnContext;
import org.opensaml.saml.saml2.core.AuthnContextClassRef;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.opensaml.saml.saml2.core.AuthnStatement;
import org.opensaml.saml.saml2.core.Conditions;
import org.opensaml.saml.saml2.core.Issuer;
import org.opensaml.saml.saml2.core.NameID;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.saml.saml2.core.Status;
import org.opensaml.saml.saml2.core.StatusCode;
import org.opensaml.saml.saml2.core.Subject;
import org.opensaml.saml.saml2.core.SubjectConfirmation;
import org.opensaml.saml.saml2.core.SubjectConfirmationData;

/** Builds short-lived, request-bound assertions from the shared domain claims. */
public final class SamlResponseFactory {
  private static final Map<String, String> DEFAULT_ATTRIBUTES =
      Map.of(
          "uid",
          "uid",
          "email",
          "email",
          "displayName",
          "displayName",
          "groups",
          "groups",
          "roles",
          "roles",
          "entitlements",
          "entitlements");
  private final Clock clock;
  private final String issuer;
  private final ResponseSigner signer;
  private final boolean signResponse;

  /** Configures response signing; assertions are signed regardless of the response setting. */
  public SamlResponseFactory(Clock clock, String issuer, KeyProvider keys, boolean signResponse) {
    this.clock = clock;
    this.issuer = issuer;
    this.signer = new ResponseSigner(keys);
    this.signResponse = signResponse;
  }

  /** Creates a successful response for a currently enabled user and application-scoped access. */
  public Response success(
      AuthnRequest request,
      SamlServiceProvider sp,
      User user,
      EffectiveAccess access,
      Instant authTime) {
    if (!user.enabled() || authTime == null || authTime.isAfter(clock.instant())) {
      throw new IllegalArgumentException("User authentication unavailable");
    }
    final var response = base(request, sp, StatusCode.SUCCESS, null);
    Assertion assertion = SamlXml.build(Assertion.DEFAULT_ELEMENT_NAME);
    assertion.setID(id());
    assertion.setVersion(SAMLVersion.VERSION_20);
    assertion.setIssueInstant(clock.instant());
    assertion.setIssuer(issuer());
    Subject subject = SamlXml.build(Subject.DEFAULT_ELEMENT_NAME);
    NameID name = SamlXml.build(NameID.DEFAULT_ELEMENT_NAME);
    name.setFormat(AuthnRequestParser.nameIdFormat(sp.nameIdFormat()));
    if ("emailAddress".equals(sp.nameIdFormat())) {
      if (user.email() == null || user.email().isBlank()) {
        throw new IllegalArgumentException("Email NameID unavailable");
      }
      name.setValue(user.email());
    } else {
      name.setValue(user.id().toString());
    }
    subject.setNameID(name);
    SubjectConfirmation confirmation = SamlXml.build(SubjectConfirmation.DEFAULT_ELEMENT_NAME);
    confirmation.setMethod(SubjectConfirmation.METHOD_BEARER);
    SubjectConfirmationData data = SamlXml.build(SubjectConfirmationData.DEFAULT_ELEMENT_NAME);
    data.setRecipient(sp.acsUrl());
    data.setInResponseTo(request.getID());
    data.setNotOnOrAfter(clock.instant().plusSeconds(300));
    confirmation.setSubjectConfirmationData(data);
    subject.getSubjectConfirmations().add(confirmation);
    assertion.setSubject(subject);
    Conditions conditions = SamlXml.build(Conditions.DEFAULT_ELEMENT_NAME);
    conditions.setNotBefore(clock.instant().minusSeconds(30));
    conditions.setNotOnOrAfter(clock.instant().plusSeconds(300));
    AudienceRestriction restriction = SamlXml.build(AudienceRestriction.DEFAULT_ELEMENT_NAME);
    Audience audience = SamlXml.build(Audience.DEFAULT_ELEMENT_NAME);
    audience.setURI(sp.entityId());
    restriction.getAudiences().add(audience);
    conditions.getAudienceRestrictions().add(restriction);
    assertion.setConditions(conditions);
    AuthnStatement statement = SamlXml.build(AuthnStatement.DEFAULT_ELEMENT_NAME);
    statement.setAuthnInstant(authTime);
    statement.setSessionIndex(id());
    AuthnContext context = SamlXml.build(AuthnContext.DEFAULT_ELEMENT_NAME);
    AuthnContextClassRef reference = SamlXml.build(AuthnContextClassRef.DEFAULT_ELEMENT_NAME);
    reference.setURI(AuthnContext.PASSWORD_AUTHN_CTX);
    context.setAuthnContextClassRef(reference);
    statement.setAuthnContext(context);
    assertion.getAuthnStatements().add(statement);
    assertion.getAttributeStatements().add(attributes(sp, user, access));
    response.getAssertions().add(assertion);
    signer.sign(response, signResponse);
    return response;
  }

  /** Creates a signed error response only after the caller establishes a trusted callback. */
  public Response failure(AuthnRequest request, SamlServiceProvider sp, String status) {
    var response = base(request, sp, StatusCode.RESPONDER, status);
    signer.sign(response, true);
    return response;
  }

  private Response base(AuthnRequest request, SamlServiceProvider sp, String code, String subcode) {
    Response response = SamlXml.build(Response.DEFAULT_ELEMENT_NAME);
    response.setID(id());
    response.setVersion(SAMLVersion.VERSION_20);
    response.setIssueInstant(clock.instant());
    response.setDestination(sp.acsUrl());
    response.setInResponseTo(request.getID());
    response.setIssuer(issuer());
    Status status = SamlXml.build(Status.DEFAULT_ELEMENT_NAME);
    StatusCode statusCode = SamlXml.build(StatusCode.DEFAULT_ELEMENT_NAME);
    statusCode.setValue(code);
    if (subcode != null) {
      StatusCode nested = SamlXml.build(StatusCode.DEFAULT_ELEMENT_NAME);
      nested.setValue(subcode);
      statusCode.setStatusCode(nested);
    }
    status.setStatusCode(statusCode);
    response.setStatus(status);
    return response;
  }

  private Issuer issuer() {
    Issuer value = SamlXml.build(Issuer.DEFAULT_ELEMENT_NAME);
    value.setValue(issuer);
    return value;
  }

  private static AttributeStatement attributes(
      SamlServiceProvider sp, User user, EffectiveAccess access) {
    var claims =
        new HashMap<>(
            new ClaimsMapper().map(user, access, Set.of("profile", "email", "groups", "roles")));
    claims.put("uid", claims.get("sub"));
    claims.put("displayName", claims.get("preferred_username"));
    AttributeStatement statement = SamlXml.build(AttributeStatement.DEFAULT_ELEMENT_NAME);
    var mappings = sp.attributes().isEmpty() ? DEFAULT_ATTRIBUTES : sp.attributes();
    mappings.entrySet().stream()
        .sorted(Map.Entry.comparingByKey())
        .forEach(
            entry -> {
              var value = claims.get(entry.getKey());
              if (value != null) {
                Attribute attribute = SamlXml.build(Attribute.DEFAULT_ELEMENT_NAME);
                attribute.setName(entry.getValue());
                attribute.setNameFormat(Attribute.UNSPECIFIED);
                var values =
                    value instanceof Collection<?> collection
                        ? collection
                        : java.util.List.of(value);
                for (var item : values) {
                  XSString string =
                      new XSStringBuilder()
                          .buildObject(AttributeValue.DEFAULT_ELEMENT_NAME, XSString.TYPE_NAME);
                  string.setValue(item.toString());
                  attribute.getAttributeValues().add(string);
                }
                statement.getAttributes().add(attribute);
              }
            });
    return statement;
  }

  private static String id() {
    return "_" + UUID.randomUUID();
  }
}
