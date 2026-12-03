package dev.subrosa.web;

import dev.subrosa.domain.AccessAdministration;
import dev.subrosa.domain.Application;
import dev.subrosa.domain.Entitlement;
import dev.subrosa.domain.Group;
import dev.subrosa.domain.Role;
import dev.subrosa.domain.UserAdministration;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.PositiveOrZero;
import jakarta.validation.constraints.Size;
import java.security.Principal;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.server.ResponseStatusException;

@Controller
class AccessAdministrationController {
  private final AccessAdministration access;
  private final UserAdministration users;

  AccessAdministrationController(AccessAdministration access, UserAdministration users) {
    this.access = access;
    this.users = users;
  }

  @GetMapping("/admin/groups")
  String groups(Model model) {
    model.addAttribute("groups", access.groups());
    return "admin/groups";
  }

  @GetMapping("/admin/groups/new")
  String newGroup(Model model) {
    model.addAttribute("form", new GroupForm("", null));
    return "admin/group-edit";
  }

  @GetMapping("/admin/groups/{id}")
  String group(@PathVariable UUID id, Model model) {
    var group =
        access.groups().stream()
            .filter(value -> value.id().equals(id))
            .findFirst()
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    model.addAttribute("id", id);
    model.addAttribute("form", new GroupForm(group.name(), group.version()));
    model.addAttribute("users", users.list());
    model.addAttribute("members", access.members(id));
    return "admin/group-edit";
  }

  @PostMapping("/admin/groups")
  String createGroup(@Valid @ModelAttribute GroupForm form, Principal actor) {
    access.saveGroup(new Group(UUID.randomUUID(), form.name(), null), actor(actor));
    return "redirect:/admin/groups";
  }

  @PostMapping("/admin/groups/{id}")
  String saveGroup(@PathVariable UUID id, @Valid @ModelAttribute GroupForm form, Principal actor) {
    access.saveGroup(new Group(id, form.name(), version(form.version())), actor(actor));
    return "redirect:/admin/groups/" + id;
  }

  @PostMapping("/admin/groups/{id}/delete")
  String deleteGroup(
      @PathVariable UUID id, @Valid @ModelAttribute VersionForm form, Principal actor) {
    access.deleteGroup(id, form.version(), actor(actor));
    return "redirect:/admin/groups";
  }

  @PostMapping("/admin/groups/{id}/members")
  String membership(
      @PathVariable UUID id, @Valid @ModelAttribute MemberForm form, Principal actor) {
    access.membership(id, form.version(), form.userId(), form.present(), actor(actor));
    return "redirect:/admin/groups/" + id;
  }

  @GetMapping("/admin/applications")
  String applications(Model model) {
    model.addAttribute("applications", access.applications());
    return "admin/applications";
  }

  @GetMapping("/admin/applications/new")
  String newApplication(Model model) {
    model.addAttribute("form", new ApplicationForm("", "", "", null));
    return "admin/application-edit";
  }

  @GetMapping("/admin/applications/{id}")
  String application(@PathVariable UUID id, Model model) {
    var value =
        access.applications().stream()
            .filter(app -> app.id().equals(id))
            .findFirst()
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    model.addAttribute("id", id);
    model.addAttribute(
        "form",
        new ApplicationForm(value.name(), value.audience(), value.description(), value.version()));
    return "admin/application-edit";
  }

  @PostMapping("/admin/applications")
  String createApplication(@Valid @ModelAttribute ApplicationForm form, Principal actor) {
    access.saveApplication(
        new Application(UUID.randomUUID(), form.name(), form.audience(), form.description(), null),
        actor(actor));
    return "redirect:/admin/applications";
  }

  @PostMapping("/admin/applications/{id}")
  String saveApplication(
      @PathVariable UUID id, @Valid @ModelAttribute ApplicationForm form, Principal actor) {
    access.saveApplication(
        new Application(
            id, form.name(), form.audience(), form.description(), version(form.version())),
        actor(actor));
    return "redirect:/admin/applications/" + id;
  }

  @PostMapping("/admin/applications/{id}/delete")
  String deleteApplication(
      @PathVariable UUID id, @Valid @ModelAttribute VersionForm form, Principal actor) {
    access.deleteApplication(id, form.version(), actor(actor));
    return "redirect:/admin/applications";
  }

  @GetMapping("/admin/roles")
  String roles(Model model) {
    model.addAttribute("roles", access.roles());
    return "admin/roles";
  }

  @GetMapping("/admin/roles/new")
  String newRole(Model model) {
    model.addAttribute("form", new RoleForm("", null, "", null));
    model.addAttribute("applications", access.applications());
    return "admin/role-edit";
  }

  @GetMapping("/admin/roles/{id}")
  String role(@PathVariable UUID id, Model model) {
    var value =
        access.roles().stream()
            .filter(role -> role.id().equals(id))
            .findFirst()
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    model.addAttribute("id", id);
    model.addAttribute(
        "form",
        new RoleForm(
            value.name(),
            value.applicationId(),
            value.entitlements().stream()
                .map(Entitlement::value)
                .sorted()
                .collect(Collectors.joining("\n")),
            value.version()));
    model.addAttribute("applications", access.applications());
    model.addAttribute("users", users.list());
    model.addAttribute("groups", access.groups());
    model.addAttribute("assignedUsers", access.assignments(id, false));
    model.addAttribute("assignedGroups", access.assignments(id, true));
    return "admin/role-edit";
  }

  @PostMapping("/admin/roles")
  String createRole(@Valid @ModelAttribute RoleForm form, Principal actor) {
    saveRole(UUID.randomUUID(), form, null, actor);
    return "redirect:/admin/roles";
  }

  @PostMapping("/admin/roles/{id}")
  String editRole(@PathVariable UUID id, @Valid @ModelAttribute RoleForm form, Principal actor) {
    saveRole(id, form, version(form.version()), actor);
    return "redirect:/admin/roles/" + id;
  }

  @PostMapping("/admin/roles/{id}/delete")
  String deleteRole(
      @PathVariable UUID id, @Valid @ModelAttribute VersionForm form, Principal actor) {
    access.deleteRole(id, form.version(), actor(actor));
    return "redirect:/admin/roles";
  }

  @PostMapping("/admin/roles/{id}/assignments")
  String assignment(
      @PathVariable UUID id, @Valid @ModelAttribute AssignmentForm form, Principal actor) {
    if (!List.of("user", "group").contains(form.kind())) {
      throw new IllegalArgumentException("Choose a user or group assignment");
    }
    access.assignment(
        id,
        form.version(),
        form.subjectId(),
        "group".equals(form.kind()),
        form.present(),
        actor(actor));
    return "redirect:/admin/roles/" + id;
  }

  private void saveRole(UUID id, RoleForm form, Long version, Principal actor) {
    var entitlements =
        AdminForms.values(form.entitlements()).stream()
            .map(Entitlement::new)
            .collect(Collectors.toSet());
    access.saveRole(
        new Role(id, form.applicationId(), form.name(), entitlements, version), actor(actor));
  }

  static String actor(Principal actor) {
    return "user:" + actor.getName();
  }

  static long version(Long version) {
    if (version == null || version < 0) {
      throw new IllegalArgumentException("A current version is required");
    }
    return version;
  }

  record GroupForm(@NotBlank @Size(max = 200) String name, @PositiveOrZero Long version) {}

  record ApplicationForm(
      @NotBlank @Size(max = 200) String name,
      @NotBlank @Size(max = 500) String audience,
      @Size(max = 2000) String description,
      @PositiveOrZero Long version) {}

  record RoleForm(
      @NotBlank @Size(max = 200) String name,
      @NotNull UUID applicationId,
      @Size(max = 20000) String entitlements,
      @PositiveOrZero Long version) {}

  record VersionForm(@NotNull @PositiveOrZero Long version) {}

  record MemberForm(
      @NotNull @PositiveOrZero Long version, @NotNull UUID userId, @NotNull Boolean present) {}

  record AssignmentForm(
      @NotNull @PositiveOrZero Long version,
      @NotNull UUID subjectId,
      @NotBlank String kind,
      @NotNull Boolean present) {}
}
