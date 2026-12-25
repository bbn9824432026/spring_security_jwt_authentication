package dev.lab.jwt.web;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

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

    @GetMapping("/probe/authentication")
    public Map<String, Object> authenticationDetails(Authentication authentication) {
        List<String> authorities = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();
        return Map.of(
                "name", authentication.getName(),
                "authenticationType", authentication.getClass().getSimpleName(),
                "authorities", authorities);
    }
}
