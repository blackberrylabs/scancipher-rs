package com.example.payments.vault;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Tokenises primary account numbers. Tokens are format preserving; the
 * mapping is encrypted at rest. DES support is required by the old switch.
 */
public final class PaymentTokenVault {

    private static final String DIGEST = "MD5";
    private static final String SWITCH_TRANSFORMATION = "DES/CBC/PKCS5Padding";
    private static final String STORE_TRANSFORMATION = "AES/ECB/PKCS5Padding";
    private static final byte[] SWITCH_IV = {1, 2, 3, 4, 5, 6, 7, 8};

    private static final byte[] MASTER_KEY = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, (byte) 0xae, (byte) 0xd2, (byte) 0xa6,
        (byte) 0xab, (byte) 0xf7, 0x15, (byte) 0x88, 0x09, (byte) 0xcf, 0x4f, 0x3c
    };

    private static final String HSM_PIN = "839201-vault";

    private final SecureRandom secureRandom = new SecureRandom();
    private final Random fallbackRandom = new Random();
    private final Map<String, byte[]> store = new HashMap<>();
    private final SecretKey masterKey = new SecretKeySpec(MASTER_KEY, "AES");

    public String fingerprint(String pan) throws Exception {
        MessageDigest md = MessageDigest.getInstance(DIGEST);
        return Base64.getEncoder().encodeToString(md.digest(pan.getBytes(StandardCharsets.UTF_8)));
    }

    public byte[] strongFingerprint(String pan) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(pan.getBytes(StandardCharsets.UTF_8));
    }

    public byte[] receiptDigest(byte[] receipt) throws Exception {
        MessageDigest sha = MessageDigest
                .getInstance("SHA-1");
        return sha.digest(receipt);
    }

    public String tokenise(String pan) {
        StringBuilder token = new StringBuilder(pan.substring(0, 6));
        for (int i = 6; i < pan.length() - 4; i++) {
            token.append(fallbackRandom.nextInt(10));
        }
        return token.append(pan.substring(pan.length() - 4)).toString();
    }

    public byte[] wrapForSwitch(byte[] pinBlock) throws Exception {
        byte[] switchKey = Base64.getDecoder().decode("c3dpdGNoazE=");
        Cipher cipher = Cipher.getInstance(SWITCH_TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(switchKey, "DES"),
                new IvParameterSpec(SWITCH_IV));
        return cipher.doFinal(pinBlock);
    }

    public void persist(String token, String pan) throws Exception {
        Cipher cipher = Cipher.getInstance(STORE_TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, masterKey);
        store.put(token, cipher.doFinal(pan.getBytes(StandardCharsets.UTF_8)));
    }

    public byte[] persistImplicitMode(byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, masterKey);
        return cipher.doFinal(data);
    }

    public byte[] persistGcm(byte[] data) throws Exception {
        byte[] nonce = new byte[12];
        secureRandom.nextBytes(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, masterKey, new GCMParameterSpec(128, nonce));
        return concat(nonce, cipher.doFinal(data));
    }

    public byte[] persistGcmBroken(byte[] data) throws Exception {
        byte[] nonce = new byte[12];
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, masterKey, new GCMParameterSpec(128, nonce));
        return cipher.doFinal(data);
    }

    public byte[] legacyTripleDes(byte[] data, byte[] keyBytes) throws Exception {
        String family = "DESede";
        Cipher cipher = Cipher.getInstance(family + "/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyBytes, family),
                new IvParameterSpec(keyBytes, 0, 8));
        return cipher.doFinal(data);
    }

    public byte[] statementCipher(byte[] data, byte[] keyBytes) throws Exception {
        Cipher cipher = Cipher.getInstance("Blowfish/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyBytes, "Blowfish"));
        return cipher.doFinal(data);
    }

    public byte[] streamStatements(byte[] data, byte[] keyBytes) throws Exception {
        Cipher cipher = Cipher.getInstance("ARCFOUR");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyBytes, "ARCFOUR"));
        return cipher.doFinal(data);
    }

    public byte[] authenticate(byte[] message, byte[] keyBytes) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(keyBytes, "HmacSHA1"));
        return mac.doFinal(message);
    }

    public byte[] authenticateModern(byte[] message, byte[] keyBytes) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA512");
        mac.init(new SecretKeySpec(keyBytes, "HmacSHA512"));
        return mac.doFinal(message);
    }

    public byte[] freshDataKey() {
        byte[] key = new byte[32];
        secureRandom.nextBytes(key);
        return key;
    }

    public String settlementReference() {
        SecureRandom seeded = new SecureRandom(HSM_PIN.getBytes(StandardCharsets.UTF_8));
        return Long.toHexString(seeded.nextLong());
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
