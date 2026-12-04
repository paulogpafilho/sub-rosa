package dev.subrosa.web;

import dev.subrosa.domain.AccessAdministration;
import dev.subrosa.domain.OAuthAdministration;
import dev.subrosa.domain.OAuthClient;
import dev.subrosa.domain.OAuthRegistration;
import dev.subrosa.domain.SamlAdministration;
import dev.subrosa.domain.SamlServiceProvider;
import dev.subrosa.saml.SpMetadataImporter;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.PositiveOrZero;
import jakarta.validation.constraints.Size;
import java.security.Principal;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

@Controller
class RegistrationAdministrationController {
  private final OAuthAdministration clients;
  private final SamlAdministration saml;
  private final AccessAdministration access;

  RegistrationAdministrationController(
      OAuthAdministration clients, SamlAdministration saml, AccessAdministration access) {
    this.clients = clients;
    this.saml = saml;
    this.access = access;
  }

  @GetMapping("/admin/clients")
  String clients(Model model) {
    model.addAttribute("clients", clients.clients());
    return "admin/clients";
  }

  @GetMapping("/admin/clients/new")
  String newClient(Model model) {
    model.addAttribute(
        "form",
        new ClientForm(
            "",
            null,
            OAuthClient.AuthMethod.NONE,
            "authorization_code",
            "openid profile email",
            "",
            600L,
            86400L,
            null));
    model.addAttribute("applications", access.applications());
    return "admin/client-edit";
  }

  @GetMapping("/admin/clients/{id}")
  String client(@PathVariable String id, Model model) {
    var value =
        clients.find(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    model.addAttribute("id", id);
    model.addAttribute(
        "form",
        new ClientForm(
            value.clientId(),
            value.applicationId(),
            value.authMethod(),
            join(value.grants()),
            join(value.scopes()),
            join(value.redirectUris()),
            value.accessSeconds(),
            value.refreshSeconds(),
            value.version()));
    model.addAttribute("applications", access.applications());
    return "admin/client-edit";
  }

  @PostMapping("/admin/clients")
  String createClient(
      @Valid @ModelAttribute ClientForm form,
      Principal actor,
      Model model,
      HttpServletResponse response) {
    var secret = clients.save(registration(form.clientId(), form, null), actor(actor));
    return clientResult(form.clientId(), secret, model, response);
  }

  @PostMapping("/admin/clients/{id}")
  String saveClient(
      @PathVariable String id,
      @Valid @ModelAttribute ClientForm form,
      Principal actor,
      Model model,
      HttpServletResponse response) {
    var secret =
        clients.save(
            registration(id, form, AccessAdministrationController.version(form.version())),
            actor(actor));
    return clientResult(id, secret, model, response);
  }

  @PostMapping("/admin/clients/{id}/secret")
  String regenerate(
      @PathVariable String id,
      @Valid @ModelAttribute AccessAdministrationController.VersionForm form,
      Principal actor,
      Model model,
      HttpServletResponse response) {
    return clientResult(id, clients.regenerate(id, form.version(), actor(actor)), model, response);
  }

  @PostMapping("/admin/clients/{id}/delete")
  String deleteClient(
      @PathVariable String id,
      @Valid @ModelAttribute AccessAdministrationController.VersionForm form,
      Principal actor) {
    clients.delete(id, form.version(), actor(actor));
    return "redirect:/admin/clients";
  }

  @GetMapping("/admin/saml")
  String providers(Model model) {
    model.addAttribute("providers", saml.providers());
    return "admin/saml";
  }

  @GetMapping("/admin/saml/new")
  String newProvider(Model model) {
    model.addAttribute(
        "form",
        new SamlForm(
            null,
            "",
            "",
            "persistent",
            "",
            false,
            "uid=uid\nemail=email\ndisplayName=displayName\n"
                + "groups=groups\nroles=roles\nentitlements=entitlements",
            null));
    model.addAttribute("applications", access.applications());
    return "admin/saml-edit";
  }

  @GetMapping("/admin/saml/{id}")
  String provider(@PathVariable UUID id, Model model) {
    var value = saml.find(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    model.addAttribute("id", id);
    model.addAttribute(
        "form",
        new SamlForm(
            value.applicationId(),
            value.entityId(),
            value.acsUrl(),
            value.nameIdFormat(),
            value.signingCertificate(),
            value.signedRequests(),
            value.attributes().entrySet().stream()
                .sorted(Map.Entry.comparingByKey())
                .map(entry -> entry.getKey() + "=" + entry.getValue())
                .collect(Collectors.joining("\n")),
            value.version()));
    model.addAttribute("applications", access.applications());
    return "admin/saml-edit";
  }

  @PostMapping("/admin/saml/import")
  String importProvider(
      @RequestParam UUID applicationId, @RequestParam MultipartFile metadata, Model model) {
    if (metadata.isEmpty()
        || metadata.getSize() > dev.subrosa.saml.SamlXml.MAX_BYTES
        || access.applications().stream().noneMatch(app -> app.id().equals(applicationId))) {
      throw new IllegalArgumentException(
          "Choose an application and upload at most 64 KiB of SP metadata");
    }
    try {
      var imported = new SpMetadataImporter().read(metadata.getBytes());
      model.addAttribute(
          "form",
          new SamlForm(
              applicationId,
              imported.entityId(),
              imported.acsUrl(),
              imported.nameIdFormat(),
              imported.signingCertificate(),
              imported.signedRequests(),
              "uid=uid\nemail=email\ndisplayName=displayName\n"
                  + "groups=groups\nroles=roles\nentitlements=entitlements",
              null));
      model.addAttribute("applications", access.applications());
      return "admin/saml-edit";
    } catch (java.io.IOException exception) {
      throw new IllegalArgumentException("Cannot read uploaded SP metadata");
    }
  }

  @PostMapping("/admin/saml")
  String createProvider(@Valid @ModelAttribute SamlForm form, Principal actor) {
    saml.save(registrationProvider(UUID.randomUUID(), form, null), actor(actor));
    return "redirect:/admin/saml";
  }

  @PostMapping("/admin/saml/{id}")
  String saveProvider(
      @PathVariable UUID id, @Valid @ModelAttribute SamlForm form, Principal actor) {
    saml.save(
        registrationProvider(id, form, AccessAdministrationController.version(form.version())),
        actor(actor));
    return "redirect:/admin/saml/" + id;
  }

  @PostMapping("/admin/saml/{id}/delete")
  String deleteProvider(
      @PathVariable UUID id,
      @Valid @ModelAttribute AccessAdministrationController.VersionForm form,
      Principal actor) {
    saml.delete(id, form.version(), actor(actor));
    return "redirect:/admin/saml";
  }

  private static OAuthRegistration registration(String id, ClientForm form, Long version) {
    return new OAuthRegistration(
        id,
        form.applicationId(),
        form.authMethod(),
        AdminForms.values(form.grants()),
        AdminForms.values(form.scopes()),
        AdminForms.values(form.redirectUris()),
        form.accessSeconds(),
        form.refreshSeconds(),
        version);
  }

  private static SamlServiceProvider registrationProvider(UUID id, SamlForm form, Long version) {
    var attributes = new HashMap<String, String>();
    for (var line : AdminForms.values(form.attributes())) {
      var pair = line.split("=", -1);
      if (pair.length != 2 || attributes.putIfAbsent(pair[0], pair[1]) != null) {
        throw new IllegalArgumentException("Use one unique claim=attribute pair per line");
      }
    }
    return new SamlServiceProvider(
        id,
        form.applicationId(),
        form.entityId(),
        form.acsUrl(),
        form.nameIdFormat(),
        form.signingCertificate(),
        form.signedRequests(),
        attributes,
        version);
  }

  private String clientResult(String id, String secret, Model model, HttpServletResponse response) {
    if (secret == null) {
      return "redirect:/admin/clients/" + id;
    }
    response.setHeader("Cache-Control", "no-store");
    response.setHeader("Pragma", "no-cache");
    response.setHeader("Referrer-Policy", "no-referrer");
    model.addAttribute("id", id);
    model.addAttribute("secret", secret);
    return "admin/client-secret";
  }

  private static String join(java.util.Set<String> values) {
    return values.stream().sorted().collect(Collectors.joining("\n"));
  }

  private static String actor(Principal principal) {
    return AccessAdministrationController.actor(principal);
  }

  record ClientForm(
      @NotBlank @Size(max = 200) String clientId,
      @NotNull UUID applicationId,
      @NotNull OAuthClient.AuthMethod authMethod,
      @NotBlank @Size(max = 20000) String grants,
      @Size(max = 20000) String scopes,
      @Size(max = 20000) String redirectUris,
      @NotNull @Min(1) @Max(600) Long accessSeconds,
      @NotNull @Min(1) @Max(86400) Long refreshSeconds,
      @PositiveOrZero Long version) {}

  record SamlForm(
      @NotNull UUID applicationId,
      @NotBlank @Size(max = 2000) String entityId,
      @NotBlank @Size(max = 2000) String acsUrl,
      @NotBlank String nameIdFormat,
      @Size(max = 16000) String signingCertificate,
      @NotNull Boolean signedRequests,
      @Size(max = 20000) String attributes,
      @PositiveOrZero Long version) {
    @Override
    public String toString() {
      return "SamlForm[registration]";
    }
  }
}
