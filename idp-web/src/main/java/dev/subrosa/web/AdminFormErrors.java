package dev.subrosa.web;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.ui.Model;
import org.springframework.validation.BindException;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

@ControllerAdvice(
    assignableTypes = {
      AccessAdministrationController.class,
      RegistrationAdministrationController.class,
      AuditAdministrationController.class
    })
class AdminFormErrors {
  @ExceptionHandler(OptimisticLockingFailureException.class)
  String stale(Model model, HttpServletResponse response) {
    return error(
        409,
        "This record changed. Reload the current values before trying again.",
        model,
        response);
  }

  @ExceptionHandler(DataIntegrityViolationException.class)
  String integrity(Model model, HttpServletResponse response) {
    return error(
        400,
        "A unique name or identifier is already in use, or a referenced record"
            + " no longer exists. Review the current records and try again.",
        model,
        response);
  }

  @ExceptionHandler(BindException.class)
  String validation(BindException exception, Model model, HttpServletResponse response) {
    var fields =
        exception.getFieldErrors().stream().map(error -> error.getField()).distinct().toList();
    return error(
        400, "Check the required values, formats and limits for: " + fields, model, response);
  }

  @ExceptionHandler(MethodArgumentTypeMismatchException.class)
  String conversion(Model model, HttpServletResponse response) {
    return error(400, "Use valid identifiers, versions and dates (YYYY-MM-DD).", model, response);
  }

  @ExceptionHandler(IllegalArgumentException.class)
  String invalid(IllegalArgumentException exception, Model model, HttpServletResponse response) {
    return error(400, exception.getMessage(), model, response);
  }

  private String error(int status, String message, Model model, HttpServletResponse response) {
    response.setStatus(status);
    model.addAttribute("error", message);
    return "admin/form-error";
  }
}
