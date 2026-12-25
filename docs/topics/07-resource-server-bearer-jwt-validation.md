# Topic 7 — Validating bearer tokens with the resource-server support

## Part A — Conceptual explanation

### 1. Physical/mechanical reality

An HTTP request with `Authorization: Bearer <token>` enters the servlet filter chain. `BearerTokenAuthenticationFilter` extracts the bearer value and creates a `BearerTokenAuthenticationToken`. It submits that token to an `AuthenticationManager`. The lab's `ProviderManager` dispatches by authentication-token type: `JwtAuthenticationProvider` accepts the bearer token and asks `JwtDecoder` to decode it.

The configured `NimbusJwtDecoder` parses the compact JWS, verifies its HS256 signature using the configured key, and runs its default timestamp validation. Only after decode and validation succeed does the provider convert the decoded `Jwt` into an authenticated `JwtAuthenticationToken`. The filter places it in the request's `SecurityContext`; authorization and then Spring MVC can use the verified subject.

### 2. What was difficult before

Topic 6 could issue a signed token, but the application had no filter to extract a bearer token from requests, no decoder to verify it, and no authenticated principal established from it. A token string alone does not secure an endpoint.

### 3. The mechanism underneath

The important path is:

```text
BearerTokenAuthenticationFilter
  -> BearerTokenAuthenticationToken
  -> ProviderManager
  -> JwtAuthenticationProvider
  -> JwtDecoder
  -> JwtAuthenticationConverter
  -> SecurityContext
```

In this project, Topic 3 explicitly supplied an `AuthenticationManager` to `HttpSecurity`. The resource-server filter therefore reused that manager. Initially, the manager only had `DaoAuthenticationProvider` and rejected bearer tokens with `ProviderNotFoundException`. Adding `JwtAuthenticationProvider` to the same `ProviderManager` teaches it to dispatch Basic and Bearer token types to their appropriate providers.

`NimbusJwtDecoder` created with a secret key uses Spring Security's default JWT validators, including timestamp validation (`exp`/`nbf`). It does **not** make this lab's issuer and audience policy explicit: a live test accepted a correctly signed, unexpired token with the wrong `iss` and `aud`. Topic 8 will add those validators before this lab can be considered production policy-complete. The default `JwtAuthenticationConverter` maps `scope` or `scp` claims into `SCOPE_...` authorities. It does not map this token's custom `authorities` claim to `ROLE_USER`; Topic 9 will add that conversion.

### 4. How that implements the concept

The resource-server filter transforms a supplied bearer token into an authenticated principal only after the configured decoder accepts its signature and default timestamp checks. Existing URL authorization then treats that principal as authenticated.

### 5. Production trap

Adding JWT resource-server support does not automatically disable HTTP Basic, CSRF, sessions, or request caching. This lab intentionally keeps Basic enabled. Also, a JWT with a correct signature is still rejected if expired; conversely, a correctly signed token with the wrong issuer and audience is currently accepted. Do not deploy this decoder until Topic 8 adds explicit issuer/audience validation. Do not rely on the current custom `authorities` claim for role authorization until it is explicitly converted.

### 6. Observe it

Use the token returned by the login endpoint:

- Valid bearer token: `/probe` returns 200.
- No token, malformed token, altered signature, or expired token: `/probe` returns 401.
- `/probe/authentication` reports `JwtAuthenticationToken`, the JWT subject, and authorities. In Spring Security 7.2, the observed default authority includes `FACTOR_BEARER`; it does not include `ROLE_USER` from the custom claim yet.
- Valid HTTP Basic remains accepted because this lab has not disabled it.
- A correctly signed token with a wrong issuer and audience currently returns 200; this is a deliberate demonstration of the policy gap Topic 8 will close.

## Part B — Hands-on lab

### Project location

`JwtTokenConfiguration` now provides both `JwtEncoder` and `JwtDecoder` using the same key. `LabAuthenticationConfiguration` adds `JwtAuthenticationProvider` to the existing `ProviderManager`. The servlet chain enables the resource-server JWT support.

### APIs and configuration in scope

| API / type | Purpose |
|---|---|
| `spring-boot-starter-security-oauth2-resource-server` | Supplies the resource-server filter and JWT integration. |
| `oauth2ResourceServer(...).jwt(...)` | Configures bearer-token resource-server support. |
| `BearerTokenAuthenticationFilter` | Extracts the bearer credential and starts authentication. |
| `BearerTokenAuthenticationToken` | Carries the untrusted incoming token to the manager. |
| `JwtAuthenticationProvider` | Decodes a JWT and converts the verified result into an authenticated token. |
| `JwtDecoder` | Parses and validates a JWT. |
| `NimbusJwtDecoder.withSecretKey` | Builds a decoder using the lab's symmetric key. |
| `macAlgorithm(MacAlgorithm.HS256)` | Restricts signature verification to the algorithm used by the issuer. |
| `JwtAuthenticationConverter` | Converts decoded JWT claims into a principal and authorities. |
| `JwtAuthenticationToken` | Authentication type established for a successful bearer request. |
| `ProviderManager` | Dispatches each authentication token type to a supporting provider. |
| `Authentication.getName()` | Returns the subject-derived principal name after successful decode. |
| `JwtValidators.createDefault()` | Supplies default validators such as timestamp checks; not this app's explicit issuer/audience policy. |
| `JwtGrantedAuthoritiesConverter` | Default mapping from scope/scp claims to `SCOPE_` authorities. |

### Runnable code

`JwtTokenConfiguration.java` provides the shared key, encoder, and decoder:

```java
@Configuration
public class JwtTokenConfiguration {

    @Bean
    SecretKey jwtSigningKey(@Value("${jwt.lab.hmac-secret}") String secret) {
        byte[] keyBytes = secret.getBytes(StandardCharsets.UTF_8);
        if (keyBytes.length < 32) {
            throw new IllegalArgumentException(
                    "JWT_LAB_HMAC_SECRET must contain at least 32 UTF-8 bytes");
        }
        return new SecretKeySpec(keyBytes, "HmacSHA256");
    }

    @Bean
    JwtEncoder jwtEncoder(SecretKey jwtSigningKey) {
        return NimbusJwtEncoder.withSecretKey(jwtSigningKey)
                .algorithm(MacAlgorithm.HS256)
                .build();
    }

    @Bean
    JwtDecoder jwtDecoder(SecretKey jwtSigningKey) {
        return NimbusJwtDecoder.withSecretKey(jwtSigningKey)
                .macAlgorithm(MacAlgorithm.HS256)
                .build();
    }
}
```

`LabAuthenticationConfiguration` extends the existing manager with the JWT provider:

```java
@Bean
AuthenticationManager authenticationManager(
        UserDetailsService userDetailsService,
        PasswordEncoder passwordEncoder,
        JwtDecoder jwtDecoder) {
    DaoAuthenticationProvider daoProvider =
            new DaoAuthenticationProvider(userDetailsService);
    daoProvider.setPasswordEncoder(passwordEncoder);

    return new ProviderManager(List.of(
            daoProvider,
            new JwtAuthenticationProvider(jwtDecoder)));
}
```

In `SecurityConfiguration`, retain the existing Basic configurer and add:

```java
.oauth2ResourceServer(oauth2 -> oauth2.jwt(Customizer.withDefaults()))
```

The full source is in the project files: [`JwtTokenConfiguration.java`](../../src/main/java/dev/lab/jwt/token/JwtTokenConfiguration.java), [`LabAuthenticationConfiguration.java`](../../src/main/java/dev/lab/jwt/authentication/LabAuthenticationConfiguration.java), and [`SecurityConfiguration.java`](../../src/main/java/dev/lab/jwt/config/SecurityConfiguration.java).

### Run and observe

On the current worktree, use command-line overrides because a pre-existing, uncommitted `application.properties` edit sets static local values:

```bash
mvn -Djava.version=17 spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18080 --lab.user.password=topic-seven-only --jwt.lab.hmac-secret=topic-seven-lab-key-32-characters-min'
```

With the normal committed environment-based configuration, use environment variables and remove `-Djava.version=17` when running on Java 25.

Fetch a CSRF cookie/token and issue a JWT:

```bash
COOKIE_JAR=$(mktemp)
CSRF_JSON=$(curl -sS -c "$COOKIE_JAR" http://localhost:18080/auth/csrf)
CSRF=$(printf '%s' "$CSRF_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
LOGIN=$(curl -sS -b "$COOKIE_JAR" \
  -H 'Content-Type: application/json' \
  -H "X-CSRF-TOKEN: $CSRF" \
  -d '{"username":"lab","password":"topic-seven-only"}' \
  http://localhost:18080/auth/login)
TOKEN=$(printf '%s' "$LOGIN" | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
```

Valid Bearer request:

```bash
curl -i -H "Authorization: Bearer $TOKEN" http://localhost:18080/probe
curl -sS -H "Authorization: Bearer $TOKEN" http://localhost:18080/probe/authentication
```

Expected: first response is `200` with `Controller reached as: lab`. The details endpoint returns a body shaped like:

```json
{"authenticationType":"JwtAuthenticationToken","authorities":["FACTOR_BEARER"],"name":"lab"}
```

The role claim is in the token but is not mapped by the default converter yet.

Check failure cases:

```bash
curl -i http://localhost:18080/probe
curl -i -H 'Authorization: Bearer invalid' http://localhost:18080/probe
```

Expected: both return `401`. To tamper with a real token's signature:

```bash
TAMPERED=$(printf '%s' "$TOKEN" | python3 -c 'import sys; p=sys.stdin.read().split("."); p[2]=("A" if p[2][0]!="A" else "B")+p[2][1:]; print(".".join(p))')
curl -i -H "Authorization: Bearer $TAMPERED" http://localhost:18080/probe
```

Expected: `401`. A correctly signed token whose `exp` is already in the past also receives 401 due to the decoder's default timestamp validator. HTTP Basic remains functional:

```bash
curl -i -u 'lab:topic-seven-only' http://localhost:18080/probe
```

Expected: `200`.

### Broken contrast: manager has no JWT provider

Temporarily remove `new JwtAuthenticationProvider(jwtDecoder)` from the `ProviderManager` list, restart, and repeat the valid Bearer request. The Bearer filter supplies `BearerTokenAuthenticationToken`, but the manager has no supporting provider; the request receives 401 and the debug log shows `ProviderNotFoundException`. Restore the JWT provider.

### Deliberate validation gap: wrong issuer/audience

The current decoder validates the signature and default timestamp rules but does not yet validate the configured `iss` or `aud` values. A correctly signed token with `iss: "untrusted-issuer"`, `aud: "other-api"`, a future `exp`, and `sub: "lab"` currently authenticates and returns `200`. This is intentionally incomplete and is the motivation for Topic 8; do not treat this configuration as production-ready.

### Try it yourself

1. Change the decoder's configured `MacAlgorithm.HS256` to `HS384` while the issuer remains HS256; valid issued tokens should fail signature validation.
2. Inspect the JWT's `authorities` claim and compare it to `/probe/authentication`; then proceed to Topic 9 for an explicit converter.
3. Use correctly signed tokens with wrong and expected `iss`/`aud` values; observe the current gap, then add production validation in Topic 8.

### Files added or modified

- Modified `src/main/java/dev/lab/jwt/token/JwtTokenConfiguration.java` to provide a `JwtDecoder`
- Modified `src/main/java/dev/lab/jwt/authentication/LabAuthenticationConfiguration.java` to route Bearer tokens to `JwtAuthenticationProvider`
- Modified `src/main/java/dev/lab/jwt/config/SecurityConfiguration.java` to enable OAuth2 resource-server JWT support
- Modified `src/main/java/dev/lab/jwt/web/ProbeController.java` to expose authentication type and authorities
- Added `docs/topics/07-resource-server-bearer-jwt-validation.md`
- Existing uncommitted `application.properties` edits remain untouched and are excluded from this topic commit

Suggested commit message:

```text
feat: validate bearer JWTs with Spring Security resource server
```

### Validation notes

`mvn -Djava.version=17 test` compiled successfully; Java 25 is not installed here. Live tests verified a valid JWT returns 200, missing/malformed/tampered/expired tokens return 401, the controller sees `JwtAuthenticationToken`, and Basic authentication remains accepted. A correctly signed token with wrong issuer/audience returned 200, confirming the policy gap. The initial missing-provider failure was reproduced and fixed by adding `JwtAuthenticationProvider` to the configured `ProviderManager`.
