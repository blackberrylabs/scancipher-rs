package com.acme.bank.batch;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Random;
import javax.crypto.KeyAgreement;

/** Signs and exchanges keys for the statement transport, mainframe-compatible. */
final class StatementSigner {

    private StatementSigner() {}

    static KeyPair legacySigningPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024);
        return generator.generateKeyPair();
    }

    static byte[] signStatement(byte[] statement, PrivateKey key) throws Exception {
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(key, new SecureRandom());
        signature.update(statement);
        return signature.sign();
    }

    static byte[] exchangeSessionSecret(PublicKey peer) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("X25519");
        KeyAgreement agreement = KeyAgreement.getInstance("DiffieHellman");
        agreement.init(generator.generateKeyPair().getPrivate());
        agreement.doPhase(peer, true);
        return agreement.generateSecret();
    }

    static PrivateKey loadPrivateKey(byte[] pkcs8) throws Exception {
        KeyFactory factory = KeyFactory.getInstance("RSA");
        return factory.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
    }
}
