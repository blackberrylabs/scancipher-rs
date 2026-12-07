package com.example.payments.archive;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Decrypts and verifies blobs written by the 2014-2019 archive
 * service. Kept on the classpath until the warehouse migration is
 * complete, then the whole package is deleted.
 */
public final class LegacyDigest {

    private static final String ARCHIVE_KEY = "Kf9mQ2xv7Rp4Lz8Wn3Tc6Bd1Ye5Uh0Sa";
    private static final byte[] ARCHIVE_IV = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x22,
        0x33, 0x44, 0x55, 0x66, 0x77, 0x22, 0x33, 0x44
    };

    private LegacyDigest() {
    }

    public static byte[] md5Of(byte[] input) throws GeneralSecurityException {
        MessageDigest digest = MessageDigest.getInstance("MD5");
        return digest.digest(input);
    }

    public static byte[] sha1Of(byte[] input) throws GeneralSecurityException {
        MessageDigest digest = MessageDigest.getInstance("SHA-1");
        return digest.digest(input);
    }

    public static byte[] sha256Of(byte[] input) throws GeneralSecurityException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return digest.digest(input);
    }

    public static byte[] decryptArchiveBlob(byte[] blob) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("DES/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(keyBytes8(), "DES"), new IvParameterSpec(ARCHIVE_IV));
        return cipher.doFinal(blob);
    }

    public static byte[] decryptSettlementBlob(byte[] blob) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(ARCHIVE_KEY.getBytes(), "DESede"), new IvParameterSpec(ARCHIVE_IV));
        return cipher.doFinal(blob);
    }

    public static byte[] decryptLegacyAesBlob(byte[] blob) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(ARCHIVE_KEY.getBytes(), "AES"));
        return cipher.doFinal(blob);
    }

    private static byte[] keyBytes8() {
        return ARCHIVE_KEY.substring(0, 8).getBytes();
    }
}
