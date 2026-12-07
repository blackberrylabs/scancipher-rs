package com.example.identity.pqc;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;

import javax.crypto.KeyAgreement;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pqc.jcajce.spec.KEMKEMGenerateSpec;

/**
 * Onboards tenants onto the post-quantum pilot: generates ML-KEM
 * encapsulation material and ML-DSA signing keys through the
 * BouncyCastle provider. The XDH path below is the current fallback.
 */
public final class PqcOnboarding {

    private static final String PILOT_OU = "pqc-pilot-2025";

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    public KeyPair kemKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-KEM", "BC");
        return generator.generateKeyPair();
    }

    public KeyPair dsaKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA-87", "BC");
        return generator.generateKeyPair();
    }

    public KeyPair statelessKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("SLH-DSA-SHA2-128s", "BC");
        return generator.generateKeyPair();
    }

    public byte[] encapsulate(KeyPair kemPair, java.security.PublicKey peer) throws GeneralSecurityException {
        KeyAgreement agreement = KeyAgreement.getInstance("KEM", "BC");
        agreement.init(kemPair.getPrivate(), new KEMKEMGenerateSpec(peer, "HKDF-SHA256"));
        agreement.doPhase(peer, true);
        return agreement.generateSecret();
    }

    public byte[] legacySharedSecret(byte[] privateKey, java.security.PublicKey peer)
            throws GeneralSecurityException {
        KeyAgreement agreement = KeyAgreement.getInstance("XDH");
        agreement.init(java.security.KeyFactory.getInstance("XDH").generatePrivate(
                new java.security.spec.PKCS8EncodedKeySpec(privateKey)));
        agreement.doPhase(peer, true);
        return agreement.generateSecret();
    }

    public String pilotDn(String tenant) {
        return String.format("CN=%s,OU=%s,O=Example", tenant, PILOT_OU);
    }
}
