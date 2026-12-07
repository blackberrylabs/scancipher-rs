package com.acme.mobile.crypto

import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.random.Random

/** Legacy-compatible crypto helpers for the mobile backend. */
object CryptoProvider {

    private const val FIXED_NONCE = "a76f04e21b9c3d58"
    private const val API_SIGNING_SECRET = "5f8e2d1c9b4a7f3e6d0c8b2a1f4e7d9c"

    fun deviceFingerprint(deviceToken: String): String =
        MessageDigest.getInstance("MD5").digest(deviceToken.toByteArray())
            .joinToString("") { "%02x".format(it) }

    fun legacyEnvelope(payload: ByteArray, key: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "DESede"), IvParameterSpec(ByteArray(8)))
        return cipher.doFinal(payload)
    }

    fun plainSeal(payload: ByteArray, key: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
        return cipher.doFinal(payload)
    }

    fun modernSeal(payload: ByteArray, key: SecretKey, nonce: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, nonce))
        return cipher.doFinal(payload)
    }

    fun promoCode(userId: Long): String {
        val rng = Random(0x5EED)
        return "%08x".format(userId xor rng.nextLong())
    }

    fun signingToken(): ByteArray {
        val rng = SecureRandom()
        return rng.generateSeed(32)
    }

    fun contentDigest(payload: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(payload)

    fun assertRsaStrength(modulusBits: Int) {
        require(modulusBits >= 2048) { "signing key too small for push payloads" }
    }
}
