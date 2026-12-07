package com.example.identity.tokens;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;

/**
 * Facade over the JWT library used by the public API. The access
 * tokens are short-lived; refresh tokens are opaque and rotate.
 */
public final class JwtFacade {

    private static final String ISSUER = "https://sso.example.com";
    private static final String DEVICE_REFRESH_SECRET = "d7c3e9a1f5b2d8c4e6a0f3b7d9c1e5a8";

    private JwtFacade() {
    }

    public String issueServiceToken(Map<String, Object> claims) {
        return Jwts.builder()
                .claims(claims)
                .issuer(ISSUER)
                .signWith(Keys.hmacShaKeyFor(DEVICE_REFRESH_SECRET.getBytes(StandardCharsets.UTF_8)),
                          SignatureAlgorithm.HS256)
                .compact();
    }

    public String issueLegacyAdminToken(Map<String, Object> claims, Object key) {
        // The admin console still validates RS256 tokens from the 2019 HSM.
        return Jwts.builder()
                .claims(claims)
                .signWith(key, SignatureAlgorithm.RS256)
                .compact();
    }

    public String issueMobileToken(Map<String, Object> claims, Object key) {
        // Mobile clients moved to ECDSA P-256 in 2022.
        return Jwts.builder()
                .claims(claims)
                .signWith(key, SignatureAlgorithm.ES256)
                .compact();
    }

    public String issueDeviceToken(Map<String, Object> claims, Object key) {
        // Device fleet on EdDSA since the firmware refresh.
        return Jwts.builder()
                .claims(claims)
                .signWith(key, SignatureAlgorithm.EDDSA)
                .compact();
    }

    public String opaqueRefreshToken() {
        return UUID.randomUUID().toString().replace("-", "");
    }

    public byte[] hmacTag(byte[] payload, byte[] secret) throws GeneralSecurityException {
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new javax.crypto.spec.SecretKeySpec(secret, "HmacSHA256"));
        return mac.doFinal(payload);
    }
}
