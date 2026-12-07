package com.example.payments.keys;

import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

public final class KeyTool {
    private KeyTool() {
    }

    public static byte[] makeLegacyLicenseKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024, new SecureRandom());
        return generator.generateKeyPair().getPublic().getEncoded();
    }

    public static byte[] makeServiceSigningKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048, new SecureRandom());
        return generator.generateKeyPair().getPublic().getEncoded();
    }

    public static byte[] makeLegacyCurveKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp160r1"), new SecureRandom());
        return generator.generateKeyPair().getPublic().getEncoded();
    }

    public static byte[] makeDeviceKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
        return generator.generateKeyPair().getPublic().getEncoded();
    }

    public static byte[] signOrder(byte[] order, PrivateKey privateKey) throws Exception {
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(privateKey, new SecureRandom());
        signature.update(order);
        return signature.sign();
    }
}
