package com.acme.bank.batch;

import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** End-of-day statement crypto, kept compatible with the 2011 mainframe feed. */
public final class BatchCrypto {

    private static final byte[] FEED_IV = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
    private static final String LEGACY_HMAC_KEY = "c0ffee1234567890abcdef0123456789";

    private BatchCrypto() {}

    public static byte[] feedDigest(byte[] statement) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("MD5");
        return digest.digest(statement);
    }

    public static byte[] legacyEnvelope(byte[] payload, byte[] key) throws Exception {
        Cipher cipher = Cipher.getInstance("DES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "DES"), new IvParameterSpec(FEED_IV));
        return cipher.doFinal(payload);
    }

    public static byte[] archiveEnvelope(byte[] payload, byte[] key) throws Exception {
        Cipher cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "DESede"));
        return cipher.doFinal(payload);
    }

    public static byte[] backupEnvelope(byte[] payload, byte[] key) throws Exception {
        Cipher cipher = Cipher.getInstance("Blowfish/CFB/NoPadding", "BC");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "Blowfish"));
        return cipher.doFinal(payload);
    }

    public static byte[] plainSeal(byte[] payload, byte[] key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
        return cipher.doFinal(payload);
    }

    public static byte[] legacyHmac(byte[] payload) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(LEGACY_HMAC_KEY.getBytes(), "HmacSHA256"));
        return mac.doFinal(payload);
    }
}
