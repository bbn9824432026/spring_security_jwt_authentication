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
            throw new IllegalArgumentException("JWT_LAB_HMAC_SECRET must contain at least 32 UTF-8 bytes");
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
