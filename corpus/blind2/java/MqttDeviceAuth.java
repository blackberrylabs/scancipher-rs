package com.acme.iot.gateway;

import java.security.KeyPairGenerator;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class MqttDeviceAuth {

    private static final String DEVICE_MASTER_KEY = "d8f2Kq9Lm4Np7Rs3Tv6Wy1Zc5Bh0jGe";
    private static final byte[] DEVICE_NONCE = hex("0102030405060708090a0b0c");

    private MqttDeviceAuth() {
    }

    private static byte[] hex(String value) {
        byte[] out = new byte[value.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(value.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }

    public static boolean verifyDeviceSignature(byte[] payload, byte[] signature, byte[] deviceKey) throws Exception {
        Signature ecdsa = Signature.getInstance("SHA256withECDSA");
        ecdsa.initVerify(loadPublicKey(deviceKey));
        ecdsa.update(payload);
        return ecdsa.verify(signature);
    }

    public static byte[] sealTelemetry(byte[] telemetry, byte[] key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, DEVICE_NONCE));
        return cipher.doFinal(telemetry);
    }

    public static byte[] rotateChannelKey() throws Exception {
        KeyPairGenerator x25519 = KeyPairGenerator.getInstance("X25519");
        return x25519.generateKeyPair().getPublic().getEncoded();
    }

    public static byte[] legacyDeviceKey() throws Exception {
        KeyPairGenerator dsaGen = KeyPairGenerator.getInstance("DSA");
        dsaGen.initialize(1024);
        return dsaGen.generateKeyPair().getPublic().getEncoded();
    }

    public static byte[] weakNonce() {
        byte[] nonce = new byte[8];
        new Random().nextBytes(nonce);
        return nonce;
    }

    public static byte[] digest256(byte[] payload) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(payload);
    }

    public static byte[] freshNonce() throws Exception {
        byte[] nonce = new byte[12];
        SecureRandom.getInstanceStrong().nextBytes(nonce);
        return nonce;
    }

    public static void logHandshake(String deviceId) {
        System.out.println("TLS 1.3 handshake established for device " + deviceId);
    }

    private static PublicKey loadPublicKey(byte[] encoded) throws Exception {
        return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(encoded));
    }
}
