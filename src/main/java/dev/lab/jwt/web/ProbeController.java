package dev.lab.jwt.web;

import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ProbeController {

    @GetMapping("/probe")
    public String probe(Authentication authentication) {
        // Spring Security's servlet filters authenticate and authorize the request
        // before MVC invokes this handler. MVC resolves Authentication from the
        // SecurityContext established by those filters for this request.
        return "Controller reached as: " + authentication.getName();
    }
}
