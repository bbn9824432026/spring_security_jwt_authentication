package dev.lab.jwt.token;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.core.JacksonException;

import java.security.GeneralSecurityException;

@RestController
public class JwsMechanicsController {

    private final JwsMechanics jwsMechanics;

    public JwsMechanicsController(JwsMechanics jwsMechanics) {
        this.jwsMechanics = jwsMechanics;
    }

    @GetMapping("/probe/jws-mechanics")
    public JwsMechanics.JwsSnapshot inspectMechanics()
            throws JacksonException, GeneralSecurityException {
        return jwsMechanics.createDemoToken();
    }
}
