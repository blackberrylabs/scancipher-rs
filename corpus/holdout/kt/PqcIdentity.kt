package com.shop.android.identity

import java.security.KeyPairGenerator
import java.security.SecureRandom
import org.bouncycastle.jce.provider.BouncyCastleProvider

object PqcIdentity {
    fun newIdentityPair(): java.security.KeyPair {
        val generator = KeyPairGenerator.getInstance("ML-DSA-65", BouncyCastleProvider())
        generator.initialize(SecureRandom())
        return generator.generateKeyPair()
    }

    fun newBackupKemPair(): java.security.KeyPair {
        val generator = KeyPairGenerator.getInstance("ML-KEM-768", BouncyCastleProvider())
        generator.initialize(SecureRandom())
        return generator.generateKeyPair()
    }
}
