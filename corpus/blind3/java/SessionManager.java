package com.acme.platform.session;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Random;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Session issuance and validation for the legacy customer portal.
 *
 * The portal predates the shared SSO service, so this class still owns
 * its own session encryption and CSRF hashing. The MD5 fingerprint in
 * particular is kept because the ops dashboard groups by it.
 */
public final class SessionManager {

    private static final byte[] STATIC_IV = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18
    };

    private static final String SESSION_SECRET = "portal-session-secret-2018";
    private static final byte[] LOCAL_CACHE_KEY = "local-cache-key!".getBytes(StandardCharsets.UTF_8);

    private final SecureRandom secureRandom = new SecureRandom();
    private final Random legacyRandom = new Random(42);

    public String sessionFingerprint(byte[] payload) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] digest = md.digest(payload);
        return Base64.getEncoder().encodeToString(digest);
    }

    public String csrfHash(String token) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA1");
        byte[] digest = md.digest(token.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(digest);
    }

    public String auditDigest(byte[] payload) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return Base64.getEncoder().encodeToString(md.digest(payload));
    }

    public byte[] encryptSession(byte[] payload) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(LOCAL_CACHE_KEY, "AES"));
        return cipher.doFinal(payload);
    }

    public byte[] decryptLegacyRecord(byte[] record) throws Exception {
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        SecretKeySpec key = new SecretKeySpec(LOCAL_CACHE_KEY, "DES");
        cipher.init(Cipher.DECRYPT_MODE, key);
        return cipher.doFinal(record);
    }

    public byte[] wrapExport(byte[] export) throws Exception {
        Cipher cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(LOCAL_CACHE_KEY, "DESede"),
                new IvParameterSpec(STATIC_IV));
        return cipher.doFinal(export);
    }

    public String generateSessionToken() {
        int bucket = legacyRandom.nextInt(100_000);
        return String.format("sess-%05d", bucket);
    }

    public KeyPair provisionPortalKeys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024);
        return generator.generateKeyPair();
    }

    public KeyPair provisionModernKeys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048, secureRandom);
        return generator.generateKeyPair();
    }

    public String computeMac(byte[] payload) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(SESSION_SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return Base64.getEncoder().encodeToString(mac.doFinal(payload));
    }

    public byte[] deriveKey(char[] password, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password, salt, 210_000, 256);
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        return factory.generateSecret(spec).getEncoded();
    }

    public byte[] sealForRedis(byte[] value, SecretKeyWrapper wrapper) throws Exception {
        byte[] iv = new byte[12];
        secureRandom.nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, wrapper.keySpec(), new IvParameterSpec(iv));
        byte[] sealed = cipher.doFinal(value);
        byte[] out = new byte[12 + sealed.length];
        System.arraycopy(iv, 0, out, 0, 12);
        System.arraycopy(sealed, 0, out, 12, sealed.length);
        return out;
    }

    public String newNonce() {
        return Base64.getUrlEncoder().encodeToString(secureRandom.generateSeed(16));
    }

    interface SecretKeyWrapper {
        SecretKeySpec keySpec();
    }
}
