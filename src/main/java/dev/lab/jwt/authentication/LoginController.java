package dev.lab.jwt.authentication;

import dev.lab.jwt.token.AccessTokenIssuer;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;

@RestController
public class LoginController {

    private final AuthenticationManager authenticationManager;
    private final AccessTokenIssuer accessTokenIssuer;

    public LoginController(
            AuthenticationManager authenticationManager,
            AccessTokenIssuer accessTokenIssuer) {
        this.authenticationManager = authenticationManager;
        this.accessTokenIssuer = accessTokenIssuer;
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
    public Map<String, Object> login(@RequestBody LoginRequest request) {
        if (request.username() == null || request.username().isBlank()
                || request.password() == null || request.password().isBlank()) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST, "username and password must not be blank");
        }

        // This is an unauthenticated request token. The manager/provider, not this
        // controller, decides whether the credentials establish a trusted identity.
        var authentication = authenticationManager.authenticate(
                UsernamePasswordAuthenticationToken.unauthenticated(
                        request.username(), request.password()));

        // Only the manager's verified principal and authorities become token claims.
        return accessTokenIssuer.issue(authentication);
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

    public record LoginError(String code, String message) {
    }
}
