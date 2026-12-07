package com.acme.bank.batch;

import java.security.MessageDigest;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Modern seals, tokens and checksums for the end-of-day batch. */
public final class BatchSeal {

    private BatchSeal() {}

    public static byte[] modernSeal(byte[] payload, SecretKey key, byte[] nonce) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
        return cipher.doFinal(payload);
    }

    public static byte[] archiveChecksum(byte[] batch) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-1");
        return digest.digest(batch);
    }

    public static String batchToken(long batchId) {
        Random rng = new Random(20110415L);
        return Long.toHexString(batchId ^ rng.nextLong());
    }

    public static void assertKeyStrength(int modulusBits) {
        if (modulusBits < 2048) {
            throw new IllegalArgumentException("signing key too small for the batch feed");
        }
    }
}
