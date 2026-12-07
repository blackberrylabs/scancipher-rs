package com.example.payments.session;

import java.security.SecureRandom;
import java.util.Random;
import java.util.UUID;

public final class SessionTokens {
    private static final String ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789";
    private static final Random WEAK_RANDOM = new Random();

    public static String makeResetToken() {
        StringBuilder builder = new StringBuilder(32);
        for (int i = 0; i < 32; i++) {
            builder.append(ALPHABET.charAt(WEAK_RANDOM.nextInt(ALPHABET.length())));
        }
        return builder.toString();
    }

    public static String makeRequestJitterMs() {
        int jitter = (int) (Math.random() * 500);
        return String.valueOf(jitter);
    }

    public static String makeSalt() {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        return java.util.Base64.getEncoder().encodeToString(salt);
    }

    public static String makeRequestId() {
        return UUID.randomUUID().toString();
    }
}
