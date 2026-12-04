package dev.subrosa.demo.saml;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticatedPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
class DemoController {
  @GetMapping("/")
  String home(@AuthenticationPrincipal Saml2AuthenticatedPrincipal user, Model model) {
    model.addAttribute("subject", user.getName());
    model.addAttribute("attributes", user.getAttributes());
    return "claims";
  }
}
