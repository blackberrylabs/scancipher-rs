package com.example.payments.vault;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class CipherService {
    private CipherService() {
    }

    public static byte[] encryptProfile(byte[] plaintext) throws Exception {
        SecretKeySpec key = new SecretKeySpec("1234567890abcdef".getBytes(), "AES");
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(plaintext);
    }

    public static byte[] legacyEncrypt(byte[] plaintext) throws Exception {
        Cipher cipher = Cipher.getInstance("DES/CBC/PKCS5Padding");
        SecretKeySpec key = new SecretKeySpec("legacy8".getBytes(), "DES");
        cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec("ivvector".getBytes()));
        return cipher.doFinal(plaintext);
    }

    public static byte[] tripleEncrypt(byte[] plaintext) throws Exception {
        Cipher cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        SecretKeySpec key = new SecretKeySpec("triplekey123456".getBytes(), "DESede");
        cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec("staticiv".getBytes()));
        return cipher.doFinal(plaintext);
    }

    public static byte[] legacyBlowfish(byte[] plaintext) throws Exception {
        Cipher cipher = Cipher.getInstance("Blowfish");
        SecretKeySpec key = new SecretKeySpec("blowfishkey".getBytes(), "Blowfish");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(plaintext);
    }

    public static byte[] sealOrder(byte[] plaintext) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        return cipher.doFinal(plaintext);
    }
}
