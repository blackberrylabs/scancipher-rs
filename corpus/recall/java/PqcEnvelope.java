package com.example.payments.pqc;

import java.security.KeyGenerator;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Security;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public final class PqcEnvelope {
    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    private PqcEnvelope() {
    }

    public static byte[] makeDilithiumKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA-65", "BC");
        generator.initialize(new SecureRandom());
        return generator.generateKeyPair().getPublic().getEncoded();
    }

    public static byte[] makeKyberSecret() throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("ML-KEM-768", "BC");
        generator.init(new SecureRandom());
        return generator.generateKey().getEncoded();
    }
}
