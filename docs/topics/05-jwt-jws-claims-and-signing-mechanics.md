# Topic 5 — JWT, JWS, claims, and signing mechanics

## Part A — Conceptual explanation

### 1. Physical/mechanical reality

A signed JWT is commonly a compact JWS: three Base64URL segments separated by two literal periods:

```text
BASE64URL(UTF8(protected-header))
.
BASE64URL(UTF8(claims-set))
.
BASE64URL(signature)
```

For `HS256`, the signer computes HMAC-SHA-256 over the ASCII bytes of exactly:

```text
BASE64URL(header) + "." + BASE64URL(payload)
```

The signature bytes are then Base64URL-encoded without padding. A verifier recomputes the MAC over the received first two segments and compares the resulting bytes to the decoded third segment. Changing one byte of the header or payload changes the expected MAC.

Base64URL is a transport encoding, not encryption. Anyone who receives this token can decode the header and claims. A valid HMAC proves a holder of the shared key produced the signature; it does not, by itself, prove the token should be accepted for this request.

### 2. What was difficult before

Passing identity and authorization data across services without carrying a server-side session requires a well-defined representation. Ad hoc serialized objects leave details such as framing, claim naming, and integrity protection inconsistent. JWS defines a compact, verifiable representation for signed content.

### 3. The mechanism underneath

The protected header describes the signing algorithm and token type. Claims are JSON key/value pairs: registered claims include `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, and `jti`; applications may also define private claims such as `role`. The JWS signature covers the exact encoded header and payload segments—not a re-serialized JSON object.

`HS256` uses one shared secret for signing and verification. Every service that can verify an HMAC token also has enough key material to mint one. Asymmetric signatures instead let an issuer keep the private signing key while verifiers receive only public key material; key management and algorithm policy are later topics.

### 4. How that implements the concept

JWT claims carry structured data; JWS binds those exact bytes to a signature. The demo exposes both the decoded JSON and signing input, then shows that the original signature verifies while a changed payload does not.

### 5. Production trap

**A valid signature does not make claims confidential or automatically trustworthy.** A verifier must also enforce algorithm policy, issuer, audience, expiration, and other application requirements. Do not select an algorithm merely because an untrusted header requests it, and do not implement production JWT parsing or validation by hand. This endpoint exists only to expose the byte mechanics; Spring Security JOSE will provide the actual token APIs in later topics.

### 6. Observe it

Request `/probe/jws-mechanics` with the lab’s HTTP Basic credentials. The response includes the token, decoded header and claims, `header.payload` signing input, signature segment, and two booleans. Expect `signatureValid: true` and `tamperedPayloadSignatureValid: false`.

## Part B — Hands-on lab

### Project location

This topic adds `src/main/java/dev/lab/jwt/token/`. The endpoint is protected by the existing Topic 2 catch-all rule and reuses the same HTTP Basic identity from Topics 3–4. It does not issue a login token or authenticate requests with JWT.

### APIs and configuration in scope

| API / type | Purpose |
|---|---|
| JWT | Claims format for representing data as a JSON token. |
| JWS Compact Serialization | Three Base64URL segments for a signed JWS. |
| JOSE protected header | Carries signing metadata such as `alg` and `typ`. |
| `iss`, `sub`, `aud`, `iat`, `exp` | Common registered claims for issuer, subject, audience, issue time, and expiration. |
| `HS256` | HMAC using SHA-256; same key is required to sign and verify. |
| `Base64.getUrlEncoder().withoutPadding()` | Encodes bytes using JWS-compatible Base64URL without `=` padding. |
| `Base64.getUrlDecoder()` | Decodes a Base64URL segment back into bytes. |
| `Mac.getInstance("HmacSHA256")` | Obtains the JDK HMAC-SHA-256 implementation. |
| `SecretKeySpec` | Wraps key bytes with the HMAC algorithm name. |
| `MessageDigest.isEqual` | Compares signature byte arrays without a straightforward early-exit comparison. |
| `ObjectMapper` / `ObjectNode` | Creates the JSON header and claims using Spring Boot 4's Jackson 3 API (`tools.jackson`). |
| `JWT_LAB_HMAC_SECRET` | Supplies this demo's lab-only shared key from the process environment. |

### Runnable code

`src/main/java/dev/lab/jwt/token/JwsMechanics.java`:

```java
package dev.lab.jwt.token;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;

@Component
public class JwsMechanics {

    private static final Base64.Encoder BASE64_URL_ENCODER =
            Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder BASE64_URL_DECODER = Base64.getUrlDecoder();

    private final ObjectMapper objectMapper;
    private final SecretKey demoKey;

    public JwsMechanics(
            ObjectMapper objectMapper,
            @Value("${jwt.lab.hmac-secret}") String demoSecret) {
        byte[] keyBytes = demoSecret.getBytes(StandardCharsets.UTF_8);
        if (keyBytes.length < 32) {
            throw new IllegalArgumentException(
                    "JWT_LAB_HMAC_SECRET must contain at least 32 UTF-8 bytes");
        }
        this.objectMapper = objectMapper;
        this.demoKey = new SecretKeySpec(keyBytes, "HmacSHA256");
    }

    public JwsSnapshot createDemoToken() throws JacksonException, GeneralSecurityException {
        Instant now = Instant.now();
        ObjectNode header = objectMapper.createObjectNode()
                .put("alg", "HS256")
                .put("typ", "JWT");
        ObjectNode claims = objectMapper.createObjectNode()
                .put("iss", "spring-security-jwt-lab")
                .put("sub", "lab")
                .put("aud", "jws-mechanics-demo")
                .put("iat", now.getEpochSecond())
                .put("exp", now.plusSeconds(300).getEpochSecond())
                .put("role", "ROLE_USER")
                .put("admin", false);

        String headerSegment = encodeJson(header);
        String claimsSegment = encodeJson(claims);
        String signingInput = headerSegment + "." + claimsSegment;
        byte[] signature = hmac(signingInput);
        String signatureSegment = BASE64_URL_ENCODER.encodeToString(signature);

        ObjectNode tamperedClaims = claims.deepCopy();
        tamperedClaims.put("admin", true);
        String tamperedInput = headerSegment + "." + encodeJson(tamperedClaims);

        return new JwsSnapshot(
                signingInput + "." + signatureSegment,
                new String(BASE64_URL_DECODER.decode(headerSegment), StandardCharsets.UTF_8),
                new String(BASE64_URL_DECODER.decode(claimsSegment), StandardCharsets.UTF_8),
                signingInput,
                signatureSegment,
                verify(signingInput, signature),
                verify(tamperedInput, signature));
    }

    private String encodeJson(ObjectNode json) throws JacksonException {
        return BASE64_URL_ENCODER.encodeToString(objectMapper.writeValueAsBytes(json));
    }

    private byte[] hmac(String signingInput) throws GeneralSecurityException {
        // Mac instances are mutable and not thread-safe, so create one per operation.
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(demoKey);
        return mac.doFinal(signingInput.getBytes(StandardCharsets.US_ASCII));
    }

    private boolean verify(String signingInput, byte[] presentedSignature)
            throws GeneralSecurityException {
        byte[] expectedSignature = hmac(signingInput);
        return MessageDigest.isEqual(expectedSignature, presentedSignature);
    }

    public record JwsSnapshot(
            String token,
            String headerJson,
            String claimsJson,
            String signingInput,
            String signatureSegment,
            boolean signatureValid,
            boolean tamperedPayloadSignatureValid) {
    }
}
```

`src/main/java/dev/lab/jwt/token/JwsMechanicsController.java`:

```java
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
```

### Run and observe

The HMAC key below is a publicly documented **lab-only** value. Never reuse it in a real environment:

```bash
LAB_PASSWORD=topic-five-only \
JWT_LAB_HMAC_SECRET=topic-five-lab-secret-32-characters-min \
mvn spring-boot:run -Dspring-boot.run.arguments=--server.port=18080
```

Request the mechanics endpoint:

```bash
curl -sS -u 'lab:topic-five-only' http://localhost:18080/probe/jws-mechanics
```

Expected response fields:

```json
{
  "token": "<base64url-header>.<base64url-claims>.<base64url-signature>",
  "headerJson": "{\"alg\":\"HS256\",\"typ\":\"JWT\"}",
  "claimsJson": "{\"iss\":\"spring-security-jwt-lab\", ... ,\"admin\":false}",
  "signingInput": "<base64url-header>.<base64url-claims>",
  "signatureSegment": "<base64url-HMAC>",
  "signatureValid": true,
  "tamperedPayloadSignatureValid": false
}
```

The timestamps and signature vary for each request. The key observation is that the signing input is exactly the first two segments joined with a period. The `admin` claim is changed only in the tampered copy; the original HMAC does not verify against those altered bytes.

### Contrasting tampering variant

The endpoint already runs both variants side by side:

- Correct: verify the signature against the original `header.payload` — `signatureValid` is `true`.
- Broken: verify the same signature against a payload whose `admin` claim changed from `false` to `true` — `tamperedPayloadSignatureValid` is `false`.

This is cryptographic integrity only. The demo does not check whether `exp` is current or whether `iss`/`aud` match a relying service.

### Try it yourself

1. Change the original `.put("admin", false)` claim to `true`; the resulting token's own signature remains valid, proving signatures authenticate bytes rather than judging claim semantics.
2. Change `now.plusSeconds(300)` to `now.minusSeconds(300)`. The signature should still verify even though the `exp` claim is already in the past; signature verification is not claim validation.
3. Set `JWT_LAB_HMAC_SECRET=short` and restart. Startup should fail with the explicit 32-byte minimum check.

### Files added or modified

- Added `src/main/java/dev/lab/jwt/token/JwsMechanics.java`
- Added `src/main/java/dev/lab/jwt/token/JwsMechanicsController.java`
- Added `docs/topics/05-jwt-jws-claims-and-signing-mechanics.md`
- No dependency-manifest changes; this reuses Jackson 3 already provided by the Boot 4 web starter.

Suggested commit message:

```text
feat: demonstrate JWT compact JWS signing mechanics
```

### Validation notes

`mvn -Djava.version=17 test` compiled successfully because Java 25 is not installed here; the project remains configured for Java 25. The protected endpoint returned a compact three-part JWT, `signatureValid: true`, and `tamperedPayloadSignatureValid: false`. The HMAC key was supplied only through the process environment.
