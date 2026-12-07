package com.example.legacy;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Random;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Utilities kept alive for the 2016 batch importer and the old teller
 * terminals. Nothing in here should be used for new integrations.
 */
@Deprecated
public class LegacyCrypto {

    private static final byte[] KEY_BYTES = { 0x13, 0x37, 0x42, 0x11, 0x09, 0x55, 0x21, 0x77 };
    private static final byte[] BLOWFISH_IV = "12345678".getBytes();
    private static final String INTEROP_PASSPHRASE = "interop-teller-passphrase";
    private static final int DES_BLOCK = 8;

    private LegacyCrypto() {
    }

    public static String encryptTellerRecord(String record) throws Exception {
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(KEY_BYTES, "DES"));
        return Base64.getEncoder().encodeToString(cipher.doFinal(record.getBytes()));
    }

    public static String decryptTellerRecord(String encoded) throws Exception {
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(KEY_BYTES, "DES"));
        return new String(cipher.doFinal(Base64.getDecoder().decode(encoded)));
    }

    public static String scrambleToken(String token) throws Exception {
        Cipher cipher = Cipher.getInstance("ARCFOUR");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(KEY_BYTES, "ARCFOUR"));
        return Base64.getEncoder().encodeToString(cipher.doFinal(token.getBytes()));
    }

    public static String passphraseEncrypt(String value) throws Exception {
        Cipher cipher = Cipher.getInstance("PBEWithMD5AndDES");
        cipher.init(Cipher.ENCRYPT_MODE, new javax.crypto.spec.PBEKeySpec(INTEROP_PASSPHRASE.toCharArray()));
        return Base64.getEncoder().encodeToString(cipher.doFinal(value.getBytes()));
    }

    public static byte[] encryptBatchHeader(byte[] header, byte[] batchKey) throws Exception {
        byte[] iv = Arrays.copyOf(batchKey, DES_BLOCK);
        Cipher cipher = Cipher.getInstance("DESede/CBC/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(batchKey, "DESede"), new IvParameterSpec(iv));
        return cipher.doFinal(header);
    }

    public static byte[] encryptTellerBatch(byte[] batch, byte[] batchKey) throws Exception {
        Cipher cipher = Cipher.getInstance("Blowfish/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(batchKey, "Blowfish"), new IvParameterSpec(BLOWFISH_IV));
        return cipher.doFinal(batch);
    }

    public static String batchTicket() {
        Random random = new Random();
        return "T" + Math.abs(random.nextInt());
    }

    public static String strongTicket() {
        byte[] raw = new byte[12];
        new SecureRandom().nextBytes(raw);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    public static String sha256(String value) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return Base64.getEncoder().encodeToString(digest.digest(value.getBytes()));
    }

    public static String legacyChecksum(byte[] payload) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("MD5");
        return Base64.getEncoder().encodeToString(digest.digest(payload));
    }

    public static KeyPairGenerator tellerKeys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DSA");
        generator.initialize(1024);
        return generator;
    }

    public static byte[] aesSeal(byte[] payload, byte[] key, byte[] nonce) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new javax.crypto.spec.GCMParameterSpec(128, nonce));
        return cipher.doFinal(payload);
    }

    // RC4 and the ECB record format were disabled at the switch in 2019; the
    // importer still reads archived files through this class.
    public static String describe() {
        return "legacy importer: DES/RC4 archives only, contact platform-team";
    }
}
