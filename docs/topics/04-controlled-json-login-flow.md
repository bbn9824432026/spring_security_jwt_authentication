# Topic 4 — A controlled login flow

## Part A — Conceptual explanation

### 1. Physical/mechanical reality

The client sends a JSON body containing username and password to `POST /auth/login`. Spring MVC deserializes the body into a request DTO. Because `/auth/login` is public in the authorization rules, the request can reach the controller without an already authenticated user. The existing `CsrfFilter`, however, still checks the unsafe POST before MVC; the client first obtains a CSRF token and sends it back in the configured header.

The controller creates an unauthenticated `UsernamePasswordAuthenticationToken` and calls the existing `AuthenticationManager`. `ProviderManager` delegates it to `DaoAuthenticationProvider`; that provider loads the account, checks the password and account state, then returns an authenticated token or throws an `AuthenticationException`. On success, the controller returns a limited response containing the verified username and authorities. On failure, it returns a generic 401 response.

The security chain also permits only servlet `ERROR` dispatcher requests. The container uses an error dispatch after a filter rejects a request; requiring authentication for that secondary dispatch could replace the intended 403 with a Basic challenge.

### 2. What was difficult before

An application needs a place for a client to submit credentials and receive a predictable HTTP response. If the endpoint reimplements password checks, it bypasses the common provider flow and can disagree with Basic authentication or future login methods. If it returns internal exceptions, it can disclose account details.

### 3. The mechanism underneath

`AuthenticationManager.authenticate` is the handoff point between transport and credential verification. The controller's username/password token is untrusted until the manager returns an authenticated `Authentication`. Spring MVC's exception handling maps authentication failures to a response; it does not make the exception itself safe to return. The login DTO's `toString` redacts its password to reduce accidental leakage from diagnostic logging.

Calling `AuthenticationManager` directly in a controller does **not** by itself save the returned identity into the `SecurityContext` or create a login session. This lab intentionally returns a verified identity report only; it does not issue a JWT yet. The `BasicAuthenticationFilter` still authenticates protected probe requests separately.

### 4. How that implements the concept

The endpoint accepts credentials at the HTTP boundary and delegates all verification to the same manager/provider chain introduced in Topic 3. Its response is safe and explicit about the result, without claiming to establish future-request authentication.

### 5. Production trap

A 200 login response is not a bearer token, a persisted `SecurityContext`, or proof that the next request is authenticated. Don't trust a username or role supplied by the request when constructing a success response. Also, do not disable CSRF merely to make a POST easier to test: the default CSRF filter blocks state-changing requests without a session-bound token. Finally, account for the container's separate error dispatch; otherwise a later security decision for `/error` can obscure the original CSRF failure status.

### 6. Observe it

First fetch `/auth/csrf`; the response includes a token header name and token, and the response sets a session cookie. Send that cookie and token on the login POST. Correct credentials return 200; incorrect credentials return 401; omitting the CSRF token returns 403 before the login handler is called. After a successful login report, requesting `/probe` without Basic credentials still returns 401.

## Part B — Hands-on lab

### Project location

`src/main/java/dev/lab/jwt/authentication/LoginController.java` adds the JSON login route. `SecurityConfiguration` permits `/auth/login` and `/auth/csrf` before its authenticated catch-all. The existing `CsrfFilter` and `AuthenticationManager` remain enabled.

### APIs and configuration in scope

| API / type | Purpose |
|---|---|
| `@RestController` | Exposes JSON-oriented HTTP handlers. |
| `@PostMapping` / `@GetMapping` | Map login and CSRF-token retrieval routes. |
| `@RequestBody` | Deserializes the credential JSON into a DTO. |
| `AuthenticationManager.authenticate` | Delegates credential checking to Spring Security's configured provider manager. |
| `UsernamePasswordAuthenticationToken.unauthenticated` | Constructs an untrusted username/password authentication request. |
| `Authentication` | Holds the manager's verified result, including name and authorities. |
| `AuthenticationException` | Base exception for failed authentication. |
| `@ExceptionHandler` | Maps authentication failures to a controlled HTTP response. |
| `ResponseEntity` / `HttpStatus.UNAUTHORIZED` | Return an explicit 401 status and safe error body. |
| `CsrfToken` | Provides the session-bound CSRF token's header name and value. |
| `HttpServletRequest.getAttribute` | Reads the CSRF token that Spring Security exposed for the current request. |
| `requestMatchers(...).permitAll()` | Lets unauthenticated clients reach login and CSRF retrieval handlers; it does not disable CSRF. |
| `dispatcherTypeMatchers(DispatcherType.ERROR)` | Matches container error dispatches so a secondary dispatch does not replace the original failure response. |
| `CsrfFilter` | Rejects an unsafe request missing a valid CSRF token before MVC dispatch. |
| `LoginRequest` / `LoginResponse` / `LoginError` | Keep input, successful output, and failure output separate. |

### Runnable code

`LoginController.java`:

```java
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

        // The token is untrusted until the manager/provider verifies it.
        Authentication authentication = authenticationManager.authenticate(
                UsernamePasswordAuthenticationToken.unauthenticated(
                        request.username(), request.password()));

        // Return only the verified identity and authorities, never credentials.
        List<String> authorities = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();
        return new LoginResponse(authentication.getName(), authorities);
    }

    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<LoginError> handleAuthenticationFailure(
            AuthenticationException exception) {
        if (!(exception instanceof BadCredentialsException)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(new LoginError("authentication_failed", "Authentication failed"));
        }
        // Do not distinguish unknown usernames from incorrect passwords.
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
```

In the existing `SecurityConfiguration`, permit the routes while retaining CSRF:

```java
.authorizeHttpRequests(authorize -> authorize
        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
        .requestMatchers("/probe/public").permitAll()
        .requestMatchers("/auth/login", "/auth/csrf").permitAll()
        .anyRequest().authenticated())
```

### Run and observe

With Java 25 installed:

```bash
LAB_PASSWORD=topic-four-only mvn spring-boot:run -Dspring-boot.run.arguments=--server.port=18080
```

In another terminal, get a session cookie and a CSRF token:

```bash
COOKIE_JAR=$(mktemp)
CSRF_JSON=$(curl -sS -c "$COOKIE_JAR" http://localhost:18080/auth/csrf)
CSRF=$(printf '%s' "$CSRF_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
printf '%s\n' "$CSRF_JSON"
```

Expected JSON shape (the token is random and session-specific):

```json
{"headerName":"X-CSRF-TOKEN","token":"<session-token>"}
```

Submit correct credentials with the same cookie and CSRF token:

```bash
curl -i -b "$COOKIE_JAR" -c "$COOKIE_JAR" \
  -H 'Content-Type: application/json' \
  -H "X-CSRF-TOKEN: $CSRF" \
  -d '{"username":"lab","password":"topic-four-only"}' \
  http://localhost:18080/auth/login
```

Expected: `HTTP/1.1 200` and a JSON response like:

```json
{"username":"lab","authorities":["ROLE_USER","FACTOR_PASSWORD"]}
```

The extra factor authority is supplied by the current Spring Security authentication flow. No password or JWT appears in the response.

Try a wrong password with the same CSRF token:

```bash
curl -i -b "$COOKIE_JAR" \
  -H 'Content-Type: application/json' \
  -H "X-CSRF-TOKEN: $CSRF" \
  -d '{"username":"lab","password":"wrong"}' \
  http://localhost:18080/auth/login
```

Expected: `HTTP/1.1 401` and:

```json
{"code":"invalid_credentials","message":"Invalid username or password"}
```

Now omit the CSRF header:

```bash
curl -i -b "$COOKIE_JAR" \
  -H 'Content-Type: application/json' \
  -d '{"username":"lab","password":"topic-four-only"}' \
  http://localhost:18080/auth/login
```

Expected: `HTTP/1.1 403`; `CsrfFilter` rejects the request before the controller runs. The container error dispatch is permitted so it does not replace that 403 with a 401 challenge.

Finally, even after a successful login report, this request has no HTTP Basic credentials:

```bash
curl -i -b "$COOKIE_JAR" http://localhost:18080/probe
```

Expected: `HTTP/1.1 401`. Calling `AuthenticationManager` in the controller did not persist a login for later requests or mint a JWT.

### Broken contrast: trusting the request instead of authenticating

Temporarily replace the manager call and response construction with:

```java
return new LoginResponse(request.username(), List.of("ROLE_USER"));
```

Add `import java.util.List;` if needed. Restart and post a wrong password with a valid CSRF token. The endpoint now returns **200** and claims `ROLE_USER` without verifying credentials. This falsely reports authentication success; it would become a serious vulnerability if later code minted tokens from that unverified result. Restore the `AuthenticationManager.authenticate` flow.

### Try it yourself

1. Change the password in the JSON but keep the environment value unchanged; the login should return 401.
2. Send a blank username or password; the controller should reject it with 400 before calling the manager.
3. Perform a successful login, then call `/probe` without Basic credentials. The separate request should still receive 401 because this topic returns a report rather than saving a security context or issuing a token.

### Files added or modified

- Added `src/main/java/dev/lab/jwt/authentication/LoginController.java`
- Modified `src/main/java/dev/lab/jwt/config/SecurityConfiguration.java` to permit login and CSRF retrieval
- Added `docs/topics/04-controlled-json-login-flow.md`

Suggested commit message:

```text
feat: add provider-backed JSON login endpoint
```

### Validation notes

`mvn -Djava.version=17 test` compiled successfully because Java 25 is not installed here; the project remains configured for Java 25. On the running app, the CSRF-protected correct login returned 200 and incorrect credentials returned 401. The initial no-CSRF request showed the container error dispatch could replace 403 with 401; after permitting only `DispatcherType.ERROR`, the expected 403 is preserved. A protected request after login still returns 401 without Basic credentials.
