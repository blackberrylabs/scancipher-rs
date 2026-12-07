package com.shop.payments;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;
import org.bouncycastle.pqc.jcajce.spec.KyberParameterSpec;

/** Order signing and KEM wrapping via BouncyCastle. */
public final class BouncyPqc {

    static byte[] signOrder(byte[] order, java.security.PrivateKey key) throws Exception {
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(key, new SecureRandom());
        return signature.sign();
    }

    static KeyPair newKemPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("Kyber", new BouncyCastlePQCProvider());
        generator.initialize(KyberParameterSpec.kyber768, new SecureRandom());
        return generator.generateKeyPair();
    }
}
