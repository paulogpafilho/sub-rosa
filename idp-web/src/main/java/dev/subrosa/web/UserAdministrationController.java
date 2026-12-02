package dev.subrosa.web;

import dev.subrosa.domain.PasswordHasher;
import dev.subrosa.domain.User;
import dev.subrosa.domain.UserAdministration;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.PositiveOrZero;
import jakarta.validation.constraints.Size;
import java.security.Principal;
import java.time.Clock;
import java.util.UUID;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.server.ResponseStatusException;

@Controller
class UserAdministrationController {
  private final UserAdministration users;
  private final PasswordHasher passwords;
  private final Clock clock;

  UserAdministrationController(UserAdministration users, PasswordHasher passwords, Clock clock) {
    this.users = users;
    this.passwords = passwords;
    this.clock = clock;
  }

  @GetMapping("/admin")
  String admin() {
    return "admin/index";
  }

  @GetMapping("/admin/users")
  String list(Model model) {
    model.addAttribute("users", users.list());
    return "admin/users";
  }

  @GetMapping("/admin/users/new")
  String newUser(Model model) {
    model.addAttribute("form", new CreateForm("", "", null));
    return "admin/user-new";
  }

  @GetMapping("/admin/users/{id}")
  String edit(@PathVariable UUID id, Model model) {
    model.addAttribute(
        "user",
        users.find(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND)));
    return "admin/user-edit";
  }

  @PostMapping("/admin/users")
  String create(
      @Valid @ModelAttribute("form") CreateForm form,
      BindingResult errors,
      Principal actor,
      Model model,
      HttpServletResponse response) {
    if (errors.hasErrors()) {
      return creationError(
          form,
          errors.getFieldErrors().stream()
              .map(error -> error.getField() + ": " + error.getDefaultMessage())
              .toList()
              .toString(),
          model,
          response);
    }
    final String hash;
    try {
      hash = passwords.hash(form.password());
    } catch (IllegalArgumentException exception) {
      return creationError(form, exception.getMessage(), model, response);
    }
    try {
      users.create(
          new User(
              UUID.randomUUID(),
              form.username(),
              form.email().isBlank() ? null : form.email(),
              hash,
              true,
              0,
              null,
              clock.instant()),
          "user:" + actor.getName());
    } catch (DataIntegrityViolationException exception) {
      return creationError(form, "Username is already in use.", model, response);
    }
    return "redirect:/admin/users";
  }

  @PostMapping("/admin/users/{id}/enabled")
  String setEnabled(
      @PathVariable UUID id,
      @Valid @ModelAttribute StatusForm form,
      BindingResult errors,
      Principal actor,
      Model model,
      HttpServletResponse response) {
    if (errors.hasErrors()) {
      return editError(
          id, 400, "A valid version and enabled status are required.", model, response);
    }
    if (!users.setEnabled(
        id, form.version(), form.enabled(), "user:" + actor.getName(), clock.instant())) {
      return editError(
          id, 409, "This user changed. Review the current values and try again.", model, response);
    }
    return "redirect:/admin/users/" + id;
  }

  @PostMapping("/admin/users/{id}/password")
  String resetPassword(
      @PathVariable UUID id,
      @Valid @ModelAttribute PasswordForm form,
      BindingResult errors,
      Principal actor,
      Model model,
      HttpServletResponse response) {
    if (errors.hasErrors()) {
      return editError(
          id,
          400,
          "A valid version and nonempty password within the password limit are required.",
          model,
          response);
    }
    final String hash;
    try {
      hash = passwords.hash(form.password());
    } catch (IllegalArgumentException exception) {
      return editError(id, 400, exception.getMessage(), model, response);
    }
    if (!users.resetPassword(
        id, form.version(), hash, "user:" + actor.getName(), clock.instant())) {
      return editError(
          id, 409, "This user changed. Review the current values and try again.", model, response);
    }
    return "redirect:/admin/users/" + id;
  }

  private String creationError(
      CreateForm form, String message, Model model, HttpServletResponse response) {
    response.setStatus(400);
    model.addAttribute("form", new CreateForm(form.username(), form.email(), null));
    model.addAttribute("error", message);
    return "admin/user-new";
  }

  private String editError(
      UUID id, int status, String message, Model model, HttpServletResponse response) {
    response.setStatus(status);
    model.addAttribute("error", message);
    return edit(id, model);
  }

  record CreateForm(
      @NotBlank @Size(max = 200) String username,
      @NotNull @Email @Size(max = 320) String email,
      @NotEmpty @Size(max = 72) String password) {
    @Override
    public String toString() {
      return "CreateForm[redacted]";
    }
  }

  record StatusForm(@NotNull @PositiveOrZero Long version, @NotNull Boolean enabled) {}

  record PasswordForm(
      @NotNull @PositiveOrZero Long version, @NotEmpty @Size(max = 72) String password) {
    @Override
    public String toString() {
      return "PasswordForm[redacted]";
    }
  }
}
