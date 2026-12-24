package dev.lab.jwt.web;

import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ProbeController {

    @GetMapping("/probe")
    public String probe(Authentication authentication) {
        // A permitAll rule can reach this handler without an authenticated
        // servlet principal, so Authentication is not guaranteed to be present.
        return "Controller reached as: "
                + (authentication == null ? "anonymous" : authentication.getName());
    }

    @GetMapping("/probe/public")
    public String publicProbe() {
        return "Public controller reached";
    }
}
