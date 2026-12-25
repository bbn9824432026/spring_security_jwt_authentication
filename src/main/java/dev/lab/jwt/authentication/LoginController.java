package dev.lab.jwt.authentication;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

@RestController
public class LoginController {

    private final AuthenticationManager authenticationManager;

    public LoginController(AuthenticationManager authenticationManager) {
        this.authenticationManager = authenticationManager;
    }

    @GetMapping("/auth/csrf")
    public CsrfResponse csrf(HttpServletRequest request) {
        CsrfToken csrfToken = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
        if (csrfToken == null) {
            throw new IllegalStateException("CSRF token was not made available");
        }
        // Reading the token materializes Spring Security's deferred CSRF token for this session.
        return new CsrfResponse(csrfToken.getHeaderName(), csrfToken.getToken());
    }

    @PostMapping("/auth/login")
    public LoginResponse login(@RequestBody LoginRequest request) {
        if (request.username() == null || request.username().isBlank()
                || request.password() == null || request.password().isBlank()) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST, "username and password must not be blank");
        }

        // This is an unauthenticated request token. The manager/provider, not this
        // controller, decides whether the credentials establish a trusted identity.
        Authentication authentication = authenticationManager.authenticate(
                UsernamePasswordAuthenticationToken.unauthenticated(
                        request.username(), request.password()));

        // Report only the verified identity and authorities, never credentials.
        List<String> authorities = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();
        return new LoginResponse(authentication.getName(), authorities);
    }

    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<LoginError> handleAuthenticationFailure(AuthenticationException exception) {
        if (!(exception instanceof BadCredentialsException)) {
            // Avoid turning infrastructure or account-state failures into success-shaped responses.
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(new LoginError("authentication_failed", "Authentication failed"));
        }
        // Do not distinguish unknown usernames from incorrect passwords in the response.
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(new LoginError("invalid_credentials", "Invalid username or password"));
    }

    public record CsrfResponse(String headerName, String token) {
    }

    public record LoginRequest(String username, String password) {

        @Override
        public String toString() {
            return "LoginRequest[username=" + username + ", password=[REDACTED]]";
        }
    }

    public record LoginResponse(String username, List<String> authorities) {
    }

    public record LoginError(String code, String message) {
    }
}
