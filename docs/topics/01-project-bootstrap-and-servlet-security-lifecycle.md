# Topic 1 — Project bootstrap and the servlet security lifecycle

## Assumptions

- Java 25
- Maven
- Spring Boot 4.2.1
- Servlet-based Spring MVC with embedded Tomcat
- Static, lab-only credentials; no DAO layer

The project is configured for Java 25. The initial local validation used Java 17 with a temporary Maven property override because Java 25 was not installed in the validation environment.

## Part A — Conceptual explanation

### 1. Physical/mechanical reality

An HTTP request arrives as bytes over a socket. Embedded Tomcat parses those bytes into a servlet request and sends it through the servlet filter chain. Spring Security's `DelegatingFilterProxy` connects that container chain to Spring's `FilterChainProxy`, which selects a security filter chain and runs its filters before the request can reach Spring MVC's `DispatcherServlet`.

In this lab, those filters process HTTP Basic credentials, establish an authenticated `Authentication` in the request's `SecurityContext`, and enforce access. Only then does MVC invoke the controller. At the end of request processing, Spring Security clears the thread-associated context so a reused server thread cannot carry one request's identity into another.

### 2. What was difficult before

If every controller checked credentials itself, each route could implement different rules—or one route could forget to check at all. Centralizing those checks in the filter chain makes the security decision happen before controller code runs.

### 3. The mechanism underneath

`FilterChainProxy` selects and invokes servlet `Filter`s. Here, `BasicAuthenticationFilter` processes the `Authorization: Basic ...` header; `ExceptionTranslationFilter` translates security failures into an HTTP response; and `AuthorizationFilter` makes the access decision. Spring Security stores the current identity in `SecurityContextHolder` while the request is processed.

Basic credentials are Base64-encoded, **not encrypted**. Real Basic authentication requires TLS.

### 4. How that implements the concept

Spring Security's servlet integration puts authentication and authorization in a consistent place ahead of MVC, and makes the authenticated identity available to the controller only after the filters establish it.

### 5. Production trap

Adding the security starter does not create JWT authentication. Boot's default setup uses HTTP Basic and protects requests by default. It also includes CSRF and request caching; the unauthenticated request in this lab creates a `JSESSIONID`. That is not a stateless JWT setup.

### 6. Observe it

The app enables Spring Security `DEBUG` logs. Look for `DefaultSecurityFilterChain` at startup and `FilterChainProxy: Securing GET /probe` per request.

## Part B — Hands-on lab

### Project location

The application bootstrap is in `src/main/java/dev/lab/jwt/`; the probe endpoint is in `src/main/java/dev/lab/jwt/web/`. This topic leaves Spring Security's default chain in place so its behavior is visible.

### APIs and configuration in scope

| API / setting | Purpose |
|---|---|
| `spring-boot-starter-parent` | Manages compatible dependency and plugin versions. |
| `spring-boot-starter-webmvc` | Adds servlet-based Spring MVC and the embedded servlet container. |
| `spring-boot-starter-security` | Adds Spring Security's servlet integration and default security configuration. |
| `@SpringBootApplication` | Marks the Boot application and enables auto-configuration and component scanning. |
| `SpringApplication.run` | Creates the Spring application context and starts the embedded server. |
| `DelegatingFilterProxy` | Bridges the servlet container's filter chain to Spring-managed security. |
| `FilterChainProxy` | Selects and runs Spring Security filters for a request. |
| `BasicAuthenticationFilter` | Authenticates HTTP Basic credentials in this default setup. |
| `SecurityContextHolder` / `Authentication` | Exposes the current request's authenticated identity to downstream code. |
| `@RestController` / `@GetMapping` | Maps an HTTP route to a controller method. |
| `server.port` | Configures the embedded server's port. |
| `spring.security.user.name/password/roles` | Configures Boot's default in-memory lab user. |
| `logging.level.org.springframework.security` | Enables security debug logs for observing filter activity. |
| `mvn test` / `mvn spring-boot:run` | Compile and test, or run the application. |

### Runnable code

The complete source is in the project files:

- [`pom.xml`](../../pom.xml)
- [`JwtLabApplication.java`](../../src/main/java/dev/lab/jwt/JwtLabApplication.java)
- [`ProbeController.java`](../../src/main/java/dev/lab/jwt/web/ProbeController.java)
- [`application.properties`](../../src/main/resources/application.properties)

The controller's `Authentication` argument reflects the principal exposed to MVC after the security filters run. A `permitAll` policy can allow a request with no authenticated servlet principal, so the handler must not assume that argument is always non-null:

```java
@RestController
public class ProbeController {

    @GetMapping("/probe")
    public String probe(Authentication authentication) {
        // A permitAll rule can reach this handler without an authenticated
        // servlet principal, so Authentication is not guaranteed to be present.
        return "Controller reached as: "
                + (authentication == null ? "anonymous" : authentication.getName());
    }
}
```

`application.properties` supplies a deterministic lab user from the environment and enables security tracing:

```properties
server.port=8080

# Lab-only credential supplied through the environment.
spring.security.user.name=lab
spring.security.user.password=${LAB_PASSWORD}
spring.security.user.roles=USER

logging.level.org.springframework.security=DEBUG
```

### Run and observe

With Java 25 installed:

```bash
LAB_PASSWORD=topic-one-only mvn spring-boot:run
```

In another terminal, try the contrasting unauthenticated request:

```bash
curl -i http://localhost:8080/probe
```

Expected: `HTTP/1.1 401` and a `WWW-Authenticate: Basic realm="Realm"...` header. The controller does not run; the security filters reject the request first.

Send valid Basic credentials:

```bash
curl -i -u 'lab:topic-one-only' http://localhost:8080/probe
```

Expected status and body:

```text
HTTP/1.1 200

Controller reached as: lab
```

The debug log should show the configured chain—including `BasicAuthenticationFilter`, `CsrfFilter`, and `AuthorizationFilter`—then `FilterChainProxy: Securing GET /probe`. The 401 response may include `JSESSIONID`: the default request cache saves the original request, another sign this baseline is not stateless.

If port 8080 is occupied, run on 18080 instead:

```bash
LAB_PASSWORD=topic-one-only mvn spring-boot:run -Dspring-boot.run.arguments=--server.port=18080
```

Then use `http://localhost:18080/probe` in the `curl` commands.

### Try it yourself

1. Change the password in the `curl -u` command but not `LAB_PASSWORD`; expect 401. Restore it and expect 200.
2. Temporarily remove `spring-boot-starter-security`, restart, and request `/probe` without credentials. Compare with the protected request while the starter is present.
3. Change the security log level from `DEBUG` to `INFO`; the request still behaves the same, but the filter-chain trace disappears.

### Files added

- `.gitignore`
- `pom.xml`
- `src/main/java/dev/lab/jwt/JwtLabApplication.java`
- `src/main/java/dev/lab/jwt/web/ProbeController.java`
- `src/main/resources/application.properties`
- `docs/topics/01-project-bootstrap-and-servlet-security-lifecycle.md`

Suggested commit message:

```text
feat: bootstrap Spring Security servlet lifecycle lab
```

### Validation notes

Maven compilation and the HTTP checks succeeded using the installed Java 17 via a temporary `-Djava.version=17` override; the project itself remains configured for Java 25. Java 25 was not installed in the validation environment, so validation on that exact runtime remains outstanding. Port 8080 was already occupied during the HTTP check, so the lab was run on port 18080.
