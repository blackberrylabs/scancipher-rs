package com.acme.kms;

import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import javax.crypto.KeyGenerator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public final class KeyRotationService {

    private static final Logger log = LoggerFactory.getLogger(KeyRotationService.class);

    private static final String LEGACY_PEM = "-----BEGIN RSA PRIVATE KEY-----\n"
            + "MIIBOgIBAAJBAKq2f6x1r7zT0eQ9Wm3VbYd8LpK5cN2Hs4A1jF7Gh9iK0lMnBvCx\n"
            + "-----END RSA PRIVATE KEY-----\n";

    private KeyRotationService() {
    }

    public static String rotateSigningKey() throws Exception {
        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(2048, new SecureRandom());
        String fingerprint = Base64.getEncoder()
                .encodeToString(rsaGen.generateKeyPair().getPublic().getEncoded());
        log.info("signing key rotated, fingerprint={}", fingerprint);
        return fingerprint;
    }

    public static String loadVpnKey() throws Exception {
        KeyPairGenerator vpnGen = KeyPairGenerator.getInstance("RSA");
        vpnGen.initialize(1024);
        return Base64.getEncoder().encodeToString(vpnGen.generateKeyPair().getPublic().getEncoded());
    }

    public static byte[] rotateEcKey() throws Exception {
        KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
        ecGen.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
        return ecGen.generateKeyPair().getPublic().getEncoded();
    }

    public static byte[] legacyDeviceKey() throws Exception {
        KeyPairGenerator ecLegacy = KeyPairGenerator.getInstance("EC");
        ecLegacy.initialize(new ECGenParameterSpec("secp192r1"));
        return ecLegacy.generateKeyPair().getPublic().getEncoded();
    }

    public static byte[] rotateMlDsaKey() throws Exception {
        KeyPairGenerator mlDsa = KeyPairGenerator.getInstance("ML-DSA-65");
        mlDsa.initialize(new SecureRandom());
        return mlDsa.generateKeyPair().getPublic().getEncoded();
    }

    public static byte[] freshAesKey() throws Exception {
        return KeyGenerator.getInstance("AES").generateKey().getEncoded();
    }

    public static String legacyPemThumbprint() {
        return Integer.toHexString(LEGACY_PEM.hashCode());
    }
}
