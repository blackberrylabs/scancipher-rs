package com.example.payments.legacy;

import java.security.SecureRandom;
import java.util.Random;

public final class LegacyCrypto {
    private static final String HASH_ALGO = "md5";
    private static final String DIGEST_ALGO = "sha1";
    private static final String CIPHER_NAME = "des-cbc";
    private static final String LEGACY_CIPHER = "des-ede3-cbc";
    private static final String LEGACY_MODE = "3des";
    private static final String HASH_ALGORITHM = "sha256";
    private static final Random CLOCK_RANDOM = new Random(System.currentTimeMillis());
    private static final Random FIXED_SEED_RANDOM = new Random(42);

    private LegacyCrypto() {
    }

    public static String makeResetToken() {
        long token = System.nanoTime();
        return Long.toHexString(token);
    }

    public static int makeLegacyOtp() {
        return CLOCK_RANDOM.nextInt(1000000);
    }

    public static String makeSalt() {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        return java.util.Base64.getEncoder().encodeToString(salt);
    }
}
