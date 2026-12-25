# Topic 6 — Issuing JWTs with Spring Security JOSE

## Part A — Conceptual explanation

### 1. Physical/mechanical reality

After the login endpoint receives credentials, it submits an unauthenticated username/password token to `AuthenticationManager`. Only after the manager returns a verified `Authentication` does `AccessTokenIssuer` build a `JwtClaimsSet` and protected `JwsHeader`. `JwtEncoder` passes those values to `NimbusJwtEncoder`, which serializes the header and claims, Base64URL-encodes them, signs the compact signing input with the configured HMAC key, and returns a `Jwt` containing the compact token string.

The login controller returns that string as `access_token`, along with `token_type` and `expires_in`. The current lab uses an HS256 shared secret: the exact key that can create a valid MAC can also create other valid tokens, so every verifier holding the same secret is also capable of signing.

### 2. What was difficult before

Topic 5 showed the serialization bytes by hand. Repeating that approach in an application would mean each caller owns JSON canonicalization, header construction, algorithm handling, signature encoding, and edge cases. A small difference in serialized bytes changes the signature; a mistaken verifier or algorithm policy can accept tokens it should reject.

### 3. The mechanism underneath

Spring Security separates token creation into:

- `JwtClaimsSet`: claim values such as issuer, subject, audience, issued-at, expiry, token ID, and custom authorities.
- `JwsHeader`: the JWS metadata and selected signing algorithm.
- `JwtEncoderParameters`: the immutable input pair passed to the encoder.
- `JwtEncoder`: the abstraction the application uses.
- `NimbusJwtEncoder`: the JOSE implementation that performs compact serialization and signing.

This lab pins `MacAlgorithm.HS256` in both the encoder configuration and the JWS header. `issuedAt` and `expiresAt` are explicit `Instant`s, and the token ID is a fresh UUID. The five-minute lifetime is a lab policy—not a universal safe default.

### 4. How that implements the concept

The login flow from Topic 4 now issues an access token only after `AuthenticationManager` verifies the credentials. Claims derive from that trusted result, never from client-supplied role or username fields. The earlier mechanics endpoint remains for inspecting compact JWS bytes.

### 5. Production trap

**Issuing a JWT is not the same as validating or accepting one.** This topic creates tokens, but the protected probe endpoints still require Basic authentication until the resource-server filter chain is configured in Topic 7. Also, HS256 distributes signing authority to every verifier. Use it only when that trust model is intentional; the key here is a public lab value and must never be reused in production.

The issuer and audience are fixed lab values here; Topic 8 will make validation policy explicit. Do not treat decoded claims as verified until a resource server validates the signature and claim policy.

### 6. Observe it

Submit a valid login using the existing CSRF token and cookie. The response includes a three-segment `access_token`, `"token_type":"Bearer"`, and `expires_in:300`. Decode the first two segments to observe `alg`, `iss`, `sub`, `aud`, `iat`, `exp`, `jti`, and `authorities`. The token also has a `kid` selected by the Nimbus encoder for its configured key.

## Part B — Hands-on lab

### Project location

Token setup and claims are in `src/main/java/dev/lab/jwt/token/`; the existing login controller now calls `AccessTokenIssuer`. The standalone mechanics endpoint still uses the shared key to demonstrate JWS internals.

### APIs and configuration in scope

| API / type | Purpose |
|---|---|
| `spring-boot-starter-security-oauth2-resource-server` | Adds Spring Security OAuth2 JOSE and resource-server support managed by Boot. |
| `JwtEncoder` | Spring Security abstraction for creating a JWT. |
| `NimbusJwtEncoder.withSecretKey` | Configures Nimbus JWT signing with a JCA `SecretKey`. |
| `MacAlgorithm.HS256` | Selects HMAC-SHA-256; configured explicitly in this lab. |
| `JwtClaimsSet.builder()` | Builds typed registered claims plus custom claims. |
| `JwtClaimsSet.Builder.issuer`, `.subject`, `.audience` | Set issuer, principal subject, and intended audience. |
| `JwtClaimsSet.Builder.issuedAt`, `.expiresAt`, `.id` | Set issue time, expiration, and a unique JWT ID. |
| `JwtClaimsSet.Builder.claim` | Adds custom claims such as authorities. |
| `JwsHeader.with(...).type(...).build()` | Builds the protected JWS header with explicit algorithm and token type. |
| `JwtEncoderParameters.from(header, claims)` | Supplies both header and claim set to the encoder. |
| `JwtEncoder.encode` | Returns a `Jwt` with encoded token value, headers, and claims. |
| `SecretKey`, `SecretKeySpec` | Represent the shared HMAC signing key. |
| `Duration`, `Instant` | Express token lifetime and its absolute issue/expiry times. |
| `UUID.randomUUID()` | Provides a unique `jti` value per issued token. |

### Runnable code

The POM now includes:

```xml
<dependency>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-security-oauth2-resource-server</artifactId>
</dependency>
```

`JwtTokenConfiguration.java` centralizes the shared demo key and encoder:

```java
package dev.lab.jwt.token;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;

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
        // Pin the algorithm instead of deriving it from caller-controlled token data.
        return NimbusJwtEncoder.withSecretKey(jwtSigningKey)
                .algorithm(MacAlgorithm.HS256)
                .build();
    }
}
```

`AccessTokenIssuer.java` derives claims from Spring Security's authenticated result:

```java
package dev.lab.jwt.token;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Component
public class AccessTokenIssuer {

    private static final String ISSUER = "spring-security-jwt-lab";
    private static final String AUDIENCE = "spring-security-jwt-lab-api";
    private static final Duration TOKEN_LIFETIME = Duration.ofMinutes(5);

    private final JwtEncoder jwtEncoder;

    public AccessTokenIssuer(JwtEncoder jwtEncoder) {
        this.jwtEncoder = jwtEncoder;
    }

    public Map<String, Object> issue(Authentication authentication) {
        Instant issuedAt = Instant.now();
        Instant expiresAt = issuedAt.plus(TOKEN_LIFETIME);
        List<String> authorities = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();

        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(ISSUER)
                .subject(authentication.getName())
                .audience(List.of(AUDIENCE))
                .issuedAt(issuedAt)
                .expiresAt(expiresAt)
                .id(UUID.randomUUID().toString())
                .claim("authorities", authorities)
                .build();

        JwsHeader header = JwsHeader.with(MacAlgorithm.HS256)
                .type("JWT")
                .build();

        Jwt encoded = jwtEncoder.encode(JwtEncoderParameters.from(header, claims));
        return Map.of(
                "access_token", encoded.getTokenValue(),
                "token_type", "Bearer",
                "expires_in", TOKEN_LIFETIME.toSeconds());
    }
}
```

The `/auth/login` handler keeps the credential verification step, then delegates only its authenticated result to the token issuer:

```java
var authentication = authenticationManager.authenticate(
        UsernamePasswordAuthenticationToken.unauthenticated(
                request.username(), request.password()));
return accessTokenIssuer.issue(authentication);
```

### Run and observe

With the normal committed `application.properties` (which reads the environment), run:

```bash
LAB_PASSWORD=topic-six-only \
JWT_LAB_HMAC_SECRET=topic-six-lab-key-32-characters-min \
mvn spring-boot:run -Dspring-boot.run.arguments=--server.port=18080
```

Fetch the CSRF token and session cookie, then login:

```bash
COOKIE_JAR=$(mktemp)
CSRF_JSON=$(curl -sS -c "$COOKIE_JAR" http://localhost:18080/auth/csrf)
CSRF=$(printf '%s' "$CSRF_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
curl -sS -b "$COOKIE_JAR" \
  -H 'Content-Type: application/json' \
  -H "X-CSRF-TOKEN: $CSRF" \
  -d '{"username":"lab","password":"topic-six-only"}' \
  http://localhost:18080/auth/login
```

Expected response shape:

```json
{
  "access_token": "<three-part-signed-JWT>",
  "expires_in": 300,
  "token_type": "Bearer"
}
```

This workspace currently has uncommitted local `application.properties` overrides that take precedence over the environment variables above. On this worktree only, use command-line overrides instead:

```bash
mvn -Djava.version=17 spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18080 --lab.user.password=topic-six-only --jwt.lab.hmac-secret=topic-six-lab-key-32-characters-min'
```

Remove `-Djava.version=17` when running with the requested Java 25. The command-line secret is only a local demo value; use a secret manager or protected environment configuration for real deployment.

### Broken contrast: header and encoder algorithm disagree

Temporarily change the token header builder from:

```java
JwsHeader.with(MacAlgorithm.HS256)
```

to:

```java
JwsHeader.with(MacAlgorithm.HS384)
```

Keep the encoder pinned to HS256, restart, and submit valid credentials with a CSRF token. Token encoding should fail rather than silently issue a token whose declared algorithm and signer disagree. Restore HS256 in the header. The fixed encoder algorithm is an allowlist, not a value supplied by the request.

### Try it yourself

1. Change the token lifetime to one minute and inspect the resulting `exp` minus `iat`; expect 60 seconds.
2. Change the subject source to a request field instead of `authentication.getName()`; compare the risk to the secure implementation, then restore it.
3. Use a valid login to obtain a token, then try it as `Authorization: Bearer <token>` on `/probe`. It still returns 401: bearer-token acceptance is Topic 7, not token issuance.

### Files added or modified

- Added `spring-boot-starter-security-oauth2-resource-server` to `pom.xml`
- Added `src/main/java/dev/lab/jwt/token/JwtTokenConfiguration.java`
- Added `src/main/java/dev/lab/jwt/token/AccessTokenIssuer.java`
- Modified `src/main/java/dev/lab/jwt/token/JwsMechanics.java` to reuse the configured key bean
- Modified `src/main/java/dev/lab/jwt/authentication/LoginController.java` to return a signed token after authentication
- Added `docs/topics/06-spring-security-jose-jwt-issuance.md`
- An existing uncommitted change to `application.properties` was left untouched and will not be included in this topic's commit.

Suggested commit message:

```text
feat: issue signed JWTs with Spring Security JOSE
```

### Validation notes

`mvn -Djava.version=17 test` compiled successfully because Java 25 is not installed here; the project remains configured for Java 25. A valid CSRF-protected login returned a three-segment HS256 token with the expected claims and five-minute expiry. The signature was independently verified with Python's HMAC-SHA-256; a Bearer request to `/probe` remains 401 until resource-server support is configured.
