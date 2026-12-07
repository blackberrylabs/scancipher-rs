package com.acme.payments.legacy;

import java.security.MessageDigest;
import java.util.Base64;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public final class LegacyPaymentCipher {

    private static final byte[] FIXED_IV = {
        (byte) 0x11, (byte) 0x22, (byte) 0x33, (byte) 0x44,
        (byte) 0x55, (byte) 0x66, (byte) 0x77, (byte) 0x88,
        (byte) 0x99, (byte) 0xaa, (byte) 0xbb, (byte) 0xcc,
        (byte) 0xdd, (byte) 0xee, (byte) 0xff, (byte) 0x00
    };

    private LegacyPaymentCipher() {
    }

    public static byte[] decryptTripleDes(byte[] blob, byte[] key) throws Exception {
        Cipher des3 = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        des3.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "DESede"), new IvParameterSpec(FIXED_IV));
        return des3.doFinal(blob);
    }

    public static byte[] decryptLegacyDes(byte[] blob, byte[] key) throws Exception {
        Cipher des = Cipher.getInstance("DES/ECB/PKCS5Padding");
        des.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "DES"));
        return des.doFinal(blob);
    }

    public static byte[] decryptBlowfish(byte[] blob, byte[] key) throws Exception {
        Cipher blowfish = Cipher.getInstance("Blowfish/CBC/PKCS5Padding");
        blowfish.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "Blowfish"), new IvParameterSpec(FIXED_IV, 0, 8));
        return blowfish.doFinal(blob);
    }

    public static byte[] decryptRc4Export(byte[] blob, byte[] key) throws Exception {
        Cipher rc4 = Cipher.getInstance("RC4");
        rc4.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "RC4"));
        return rc4.doFinal(blob);
    }

    public static byte[] decryptAesExport(byte[] blob, byte[] key) throws Exception {
        Cipher aes = Cipher.getInstance("AES/ECB/NoPadding");
        aes.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"));
        return aes.doFinal(blob);
    }

    public static String legacyDigest(byte[] payload) throws Exception {
        return Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1").digest(payload));
    }

    public static byte[] sealModern(byte[] payload, byte[] key) throws Exception {
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        gcm.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, FIXED_IV));
        return gcm.doFinal(payload);
    }

    public static byte[] deriveKey(char[] password, byte[] salt) throws Exception {
        SecretKeyFactory pbkdf2 = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        PBEKeySpec spec = new PBEKeySpec(password, salt, 210000, 256);
        return pbkdf2.generateSecret(spec).getEncoded();
    }

    public static int legacySaltSeed() {
        return new Random().nextInt(Integer.MAX_VALUE);
    }
}
