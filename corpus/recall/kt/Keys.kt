package com.example.mobile.keys

import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec

object Keys {
    fun makeLegacyLicenseKey(): ByteArray {
        val generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(1024, SecureRandom())
        return generator.generateKeyPair().public.encoded
    }

    fun makeServiceKey(): ByteArray {
        val generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(2048, SecureRandom())
        return generator.generateKeyPair().public.encoded
    }

    fun makeLegacyCurveKey(): ByteArray {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp192r1"), SecureRandom())
        return generator.generateKeyPair().public.encoded
    }

    fun makeDeviceKey(): ByteArray {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
        return generator.generateKeyPair().public.encoded
    }

    fun signOrder(order: ByteArray, privateKey: java.security.PrivateKey): ByteArray {
        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initSign(privateKey, SecureRandom())
        signature.update(order)
        return signature.sign()
    }
}
