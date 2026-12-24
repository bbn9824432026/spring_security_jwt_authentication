# Topic 2 — Security defaults and the first `SecurityFilterChain`

## Part A — Conceptual explanation

### 1. Physical/mechanical reality

The servlet container still hands the parsed request to Spring Security's `FilterChainProxy`. It chooses the first configured `SecurityFilterChain` whose chain-level `RequestMatcher` matches. Within that chain, `AuthorizationFilter` evaluates request authorization rules in declaration order. The first matching rule supplies an `AuthorizationManager` decision: permit the request, require an authenticated principal, or reject it.

For a protected request with no authenticated principal, the failure unwinds through `ExceptionTranslationFilter`. With HTTP Basic configured, the entry point returns a 401 challenge. A permitted request continues through the remaining filters and into Spring MVC without requiring credentials.

### 2. What was difficult before

The default chain made the whole app behave as one secured surface. Real applications often need a deliberate split: some endpoints are public, while the rest must remain protected. Without a central rule set, endpoint policy tends to spread across controllers and become inconsistent.

### 3. The mechanism underneath

`HttpSecurity` is a builder that assembles filters and authorization configuration into a `SecurityFilterChain`. `requestMatchers` creates path matchers; `authorizeHttpRequests` registers ordered authorization rules. `anyRequest()` is a catch-all and must be last. A custom `SecurityFilterChain` bean causes Boot's default web security chain to back off; it does not mean every other security behavior (such as CSRF, security headers, or request caching) has been turned off.

This project defines one chain covering all requests. If an app defines multiple chains later, `FilterChainProxy` first selects a chain; rules inside that selected chain are then evaluated in order.

### 4. How that implements the concept

The chain centralizes route policy before MVC: `/probe/public` is allowed anonymously, and the catch-all requires authentication. The explicit `httpBasic` configuration makes the 401 behavior visible while we have not yet built JWT authentication.

### 5. Production trap

The most dangerous typo is a permissive catch-all: `.anyRequest().permitAll()` silently makes protected routes public. The public route also demonstrates a related trap: permission to access a route does not mean the request has an authenticated principal. MVC can resolve the `Authentication` argument as `null` for an anonymous request.

This chain is still not JWT or stateless: it retains defaults such as CSRF protection and request caching.

### 6. Observe it

Run the app with Spring Security `DEBUG` logging. At startup, inspect the `DefaultSecurityFilterChain` line. It should include `BasicAuthenticationFilter` and `AuthorizationFilter`; after explicitly supplying a chain, it no longer includes the generated login-page filters. For requests, compare the anonymous `/probe/public` request to the 401 challenge on anonymous `/probe`.

## Part B — Hands-on lab

### Project location

The first explicit chain lives in `src/main/java/dev/lab/jwt/config/SecurityConfiguration.java`. The existing probe controller now also exposes `/probe/public`.

### APIs and configuration in scope

| API | Purpose |
|---|---|
| `@Configuration` | Registers the class as Spring configuration. |
| `@Bean` | Publishes the configured chain into the application context. |
| `SecurityFilterChain` | Represents the configured filters and their request policy. |
| `HttpSecurity` | Builder for servlet security filters and authorization configuration. |
| `authorizeHttpRequests` | Starts ordered authorization rules for HTTP requests. |
| `requestMatchers` | Selects requests by path for a particular rule. |
| `permitAll` | Allows matching requests without authentication. |
| `anyRequest` | Matches all requests not matched earlier; place it last. |
| `authenticated` | Requires an authenticated principal for matching requests. |
| `httpBasic` | Adds HTTP Basic authentication and its challenge behavior. |
| `Customizer.withDefaults()` | Applies the defaults for the selected configurer. |
| `HttpSecurity.build()` | Assembles the configured filters into a `SecurityFilterChain`. |
| `FilterChainProxy` | Selects a matching chain, then invokes its filters. |
| `AuthorizationFilter` | Applies the first matching authorization rule in the selected chain. |
| `@EnableWebSecurity` | Enables web security explicitly; Boot already supplies this integration, so this lab does not need the annotation. |

### Code

`src/main/java/dev/lab/jwt/config/SecurityConfiguration.java`:

```java
package dev.lab.jwt.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfiguration {

    @Bean
    SecurityFilterChain labSecurityFilterChain(HttpSecurity http) throws Exception {
        return http
                .authorizeHttpRequests(authorize -> authorize
                        // This specific rule is evaluated before the catch-all below.
                        .requestMatchers("/probe/public").permitAll()
                        // Keep every route not explicitly public behind authentication.
                        .anyRequest().authenticated())
                // Explicitly choose the API-friendly Basic challenge for this lab.
                .httpBasic(Customizer.withDefaults())
                // Builds the configured filters into the SecurityFilterChain bean.
                .build();
    }
}
```

`ProbeController` retains `/probe` and adds the public route. The protected route also handles a null `Authentication` defensively so the intentionally broken policy below demonstrates access rather than a controller null dereference:

```java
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
```

### Run it

With Java 25 installed, start on port 18080 (use Java 25; the Java 17 override shown in validation notes is only for the current machine):

```bash
LAB_PASSWORD=topic-one-only mvn spring-boot:run -Dspring-boot.run.arguments=--server.port=18080
```

Public endpoint, no credentials:

```bash
curl -i http://localhost:18080/probe/public
```

Expected: `HTTP/1.1 200` and body `Public controller reached`.

Protected endpoint, no credentials:

```bash
curl -i http://localhost:18080/probe
```

Expected: `HTTP/1.1 401` with a `WWW-Authenticate: Basic realm="Realm"...` header. The controller does not run.

Protected endpoint, valid credentials:

```bash
curl -i -u 'lab:topic-one-only' http://localhost:18080/probe
```

Expected: `HTTP/1.1 200` and body `Controller reached as: lab`.

### Broken contrast: permissive catch-all

Temporarily replace:

```java
.anyRequest().authenticated()
```

with:

```java
.anyRequest().permitAll()
```

Restart and run:

```bash
curl -i http://localhost:18080/probe
```

Observed: `HTTP/1.1 200` and `Controller reached as: anonymous`. This confirms the catch-all is an actual security boundary, not just a declaration. Restore `.authenticated()` immediately after the experiment.

### Try it yourself

1. Change the public matcher to `/probes/public` (introduce the extra `s`). The request to `/probe/public` should now match the authenticated fallback and return 401 without credentials.
2. Replace `.authenticated()` with `.permitAll()` and compare `/probe` before and after the change. Restore the secure rule.
3. Move `.anyRequest().authenticated()` above the specific `requestMatchers` rule. The builder should reject adding another matcher after the catch-all; keep `anyRequest()` last.

### Files added or modified

- Added `src/main/java/dev/lab/jwt/config/SecurityConfiguration.java`
- Modified `src/main/java/dev/lab/jwt/web/ProbeController.java`
- Updated Topic 1's controller example in `docs/topics/01-project-bootstrap-and-servlet-security-lifecycle.md` to document nullable authentication on permitted routes
- Added `docs/topics/02-security-filter-chain-and-defaults.md`

Suggested commit message:

```text
feat: configure explicit Spring Security request rules
```

### Validation notes

`mvn -Djava.version=17 test` succeeded using the installed Java 17; the project continues to target Java 25. The application was run on port 18080 and all three intended outcomes were verified: public route 200, protected route 401 anonymously, and protected route 200 with credentials. The deliberately permissive catch-all was also run temporarily; it returned 200 to the anonymous `/probe` request. Java 25 was not installed here, so validation on that exact runtime remains outstanding.
