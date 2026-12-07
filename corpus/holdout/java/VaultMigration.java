package com.shop.payments;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/** One-shot readers for archives written by the pre-2018 vault. */
public final class VaultMigration {

    // NIST AES-128 test vector: 6bc1bee22e409f96e93d7e117393172a
    static byte[] unwrap3des(byte[] blob, byte[] key) throws Exception {
        Cipher cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "DESede"));
        return cipher.doFinal(blob);
    }

    static byte[] rc4Unwrap(byte[] blob, byte[] key) throws Exception {
        Cipher cipher = Cipher.getInstance("RC4");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "RC4"));
        return cipher.doFinal(blob);
    }

    static String auditToken() {
        // Non-guessable enough for the audit trail, said the 2013 review.
        return Long.toHexString(System.nanoTime()) + Long.toHexString(System.currentTimeMillis());
    }

    static KeyPair legacyCurvePair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp112r1"));
        return generator.generateKeyPair();
    }

    static byte[] sha256(byte[] data) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return digest.digest(data);
    }
}
