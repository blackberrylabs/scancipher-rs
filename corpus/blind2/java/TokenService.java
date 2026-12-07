package com.acme.portal.auth;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Random;
import javax.crypto.SecretKey;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

@Service
public class TokenService {

    private static final Logger log = LoggerFactory.getLogger(TokenService.class);

    private static final String SECRET = "8fJ2kQ9wL4mN7pR3tV6xYz1Bc5dG0hAi";

    private final SecretKey hmacKey = Keys.hmacShaKeyFor(SECRET.getBytes());

    public String issueSessionToken(String userId) {
        String jws = Jwts.builder()
                .subject(userId)
                .claim("scope", "session")
                .signWith(hmacKey)
                .compact();
        log.debug("session token issued for {}", userId);
        return jws;
    }

    public String issueAccessToken(String accountId) throws Exception {
        KeyPairGenerator rsaGenerator = KeyPairGenerator.getInstance("RSA");
        rsaGenerator.initialize(2048, new SecureRandom());
        String jws = Jwts.builder()
                .subject(accountId)
                .signWith(rsaGenerator.generateKeyPair().getPrivate(), Jwts.SIG.RS256)
                .compact();
        log.debug("access token issued via RS256 for {}", accountId);
        return jws;
    }

    public String deviceFingerprint(String ua, String lang) throws Exception {
        String raw = ua + ":" + lang;
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(raw.getBytes());
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    }

    public String legacyAvatarUrl(String email) throws Exception {
        byte[] digest = MessageDigest.getInstance("MD5").digest(email.trim().toLowerCase().getBytes());
        return "https://cdn.example.com/avatar/" + Base64.getEncoder().encodeToString(digest);
    }

    public int generateResetCode() {
        return new Random().nextInt(900000) + 100000;
    }

    public byte[] freshNonce() {
        byte[] nonce = new byte[16];
        new SecureRandom().nextBytes(nonce);
        return nonce;
    }
}
