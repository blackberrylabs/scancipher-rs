package com.example.tokens.jwt;

import java.security.KeyAgreement;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Map;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;

/**
 * Issues the JWTs for the partner gateway and keeps the legacy device
 * fleet working. The fallback paths stay until the 2018 HSMs retire.
 */
public final class JwtLibraries {

    private static final byte[] DEVICE_IV =
        { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10 };

    private JwtLibraries() {
    }

    public KeyPair deviceEcKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        return generator.generateKeyPair();
    }

    public byte[] kemSharedSecret(java.security.PrivateKey own, java.security.PublicKey peer)
            throws Exception {
        KeyAgreement agreement = KeyAgreement.getInstance("KEM", "BC");
        agreement.init(own);
        agreement.doPhase(peer, true);
        return agreement.generateSecret();
    }

    public byte[] xdhSharedSecret(java.security.PrivateKey own, java.security.PublicKey peer)
            throws Exception {
        KeyAgreement agreement = KeyAgreement.getInstance("XDH");
        agreement.init(own);
        agreement.doPhase(peer, true);
        return agreement.generateSecret();
    }

    public byte[] x25519SharedSecret(java.security.PrivateKey own, java.security.PublicKey peer)
            throws Exception {
        KeyAgreement agreement = KeyAgreement.getInstance("X25519");
        agreement.init(own);
        agreement.doPhase(peer, true);
        return agreement.generateSecret();
    }

    public byte[] x448SharedSecret(java.security.PrivateKey own, java.security.PublicKey peer)
            throws Exception {
        KeyAgreement agreement = KeyAgreement.getInstance("X448");
        agreement.init(own);
        agreement.doPhase(peer, true);
        return agreement.generateSecret();
    }

    public byte[] signDevicePayload(byte[] payload, java.security.PrivateKey key) throws Exception {
        Signature signature = Signature.getInstance("Ed25519");
        signature.initSign(key);
        signature.update(payload);
        return signature.sign();
    }

    public byte[] signRelayPayload(byte[] payload, java.security.PrivateKey key) throws Exception {
        Signature signature = Signature.getInstance("EdDSA");
        signature.initSign(key);
        signature.update(payload);
        return signature.sign();
    }

    public byte[] signAuditPayload(byte[] payload, java.security.PrivateKey key) throws Exception {
        Signature signature = Signature.getInstance("Ed448");
        signature.initSign(key);
        signature.update(payload);
        return signature.sign();
    }

    public String issueDeviceToken(Map<String, Object> claims, Object key) {
        return Jwts.builder()
                .claims(claims)
                .signWith(key, SignatureAlgorithm.EDDSA)
                .compact();
    }

    public String issueMobileToken(Map<String, Object> claims, Object key) {
        return Jwts.builder()
                .claims(claims)
                .signWith(key, SignatureAlgorithm.ES256)
                .compact();
    }

    public String issueAdminToken(Map<String, Object> claims, Object key) {
        return Jwts.builder()
                .claims(claims)
                .signWith(key, SignatureAlgorithm.RS256)
                .compact();
    }

    public String issuePartnerToken(Map<String, Object> claims, Object key) {
        return Jwts.builder()
                .claims(claims)
                .signWith(key, SignatureAlgorithm.PS256)
                .compact();
    }

    public String issueSvcToken(Map<String, Object> claims, Object key) {
        return Jwts.builder()
                .claims(claims)
                .signWith(key, Jwts.SIG.ES256)
                .compact();
    }

    public String issueIngestToken(Map<String, Object> claims, Object key) {
        return Jwts.builder()
                .claims(claims)
                .signWith(key, Jwts.SIG.RS256)
                .compact();
    }

    public String issueWebToken(Map<String, Object> claims, Object key) {
        // The web tier stayed on HMAC: symmetric, no quantum exposure.
        return Jwts.builder()
                .claims(claims)
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();
    }

    public String issuePortalToken(Map<String, Object> claims, Object key) {
        return Jwts.builder()
                .claims(claims)
                .signWith(key, Jwts.SIG.HS256)
                .compact();
    }
}
