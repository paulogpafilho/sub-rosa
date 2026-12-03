package dev.subrosa.web;

import dev.subrosa.domain.AuditEvent;
import dev.subrosa.domain.AuditReader;
import java.time.LocalDate;
import java.time.ZoneOffset;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
class AuditAdministrationController {
  private final AuditReader audit;

  AuditAdministrationController(AuditReader audit) {
    this.audit = audit;
  }

  @GetMapping("/admin/audit")
  String audit(
      @RequestParam(required = false) String actor,
      @RequestParam(required = false) AuditEvent.Type type,
      @RequestParam(required = false) LocalDate from,
      @RequestParam(required = false) LocalDate to,
      @RequestParam(required = false) Long before,
      Model model) {
    if (to != null && to.equals(LocalDate.MAX)) {
      throw new IllegalArgumentException("Invalid audit end date");
    }
    var events =
        audit.search(
            actor,
            type,
            from == null ? null : from.atStartOfDay().toInstant(ZoneOffset.UTC),
            to == null ? null : to.plusDays(1).atStartOfDay().toInstant(ZoneOffset.UTC),
            before);
    model.addAttribute("events", events);
    model.addAttribute("types", AuditEvent.Type.values());
    model.addAttribute("actor", actor);
    model.addAttribute("type", type);
    model.addAttribute("from", from);
    model.addAttribute("to", to);
    model.addAttribute("next", events.size() == 100 ? events.getLast().id() : null);
    return "admin/audit";
  }
}
