package com.example.securechat.pqc

import java.security.KeyAgreement
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.Security

/**
 * Post-quantum tunnel setup for the securechat relay: ML-KEM for the
 * key encapsulation, ML-DSA for the relay identity. XDH stays as the
 * fallback until the fleet completes the pilot.
 */
object PqTunnel {

    init {
        Security.addProvider(BouncyCastleProvider())
    }

    fun kemKeyPair(): KeyPair {
        val generator = KeyPairGenerator.getInstance("ML-KEM", "BC")
        return generator.generateKeyPair()
    }

    fun identityKeyPair(): KeyPair {
        val generator = KeyPairGenerator.getInstance("ML-DSA-65", "BC")
        return generator.generateKeyPair()
    }

    fun firmwareIdentityKeyPair(): KeyPair {
        val generator = KeyPairGenerator.getInstance("SLH-DSA-SHA2-128s", "BC")
        return generator.generateKeyPair()
    }

    fun kemSharedSecret(privateKey: java.security.PrivateKey, peerKey: java.security.PublicKey): ByteArray {
        val agreement = KeyAgreement.getInstance("KEM", "BC")
        agreement.init(privateKey)
        agreement.doPhase(peerKey, true)
        return agreement.generateSecret()
    }

    fun fallbackSharedSecret(privateKey: java.security.PrivateKey, peerKey: java.security.PublicKey): ByteArray {
        val agreement = KeyAgreement.getInstance("XDH")
        agreement.init(privateKey)
        agreement.doPhase(peerKey, true)
        return agreement.generateSecret()
    }

    fun handshakeNonce(): ByteArray {
        val nonce = ByteArray(32)
        SecureRandom().nextBytes(nonce)
        return nonce
    }
}
