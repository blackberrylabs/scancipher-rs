package com.example.mobile.pqc

import java.security.KeyPairGenerator
import java.security.Security
import org.bouncycastle.jce.provider.BouncyCastleProvider

object Pqc {
    init {
        Security.addProvider(BouncyCastleProvider())
    }

    fun makeKyberKeyPair(): ByteArray {
        val generator = KeyPairGenerator.getInstance("ML-KEM", "BC")
        return generator.generateKeyPair().public.encoded
    }

    fun makeDilithiumSignatureKey(): ByteArray {
        val generator = KeyPairGenerator.getInstance("ML-DSA-87", "BC")
        return generator.generateKeyPair().public.encoded
    }
}
