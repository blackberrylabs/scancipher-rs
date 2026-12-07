package com.shop.android.net

import java.security.KeyPairGenerator
import java.security.SecureRandom
import javax.crypto.Cipher
import kotlin.random.Random

object ApiClient {
    private const val API_TOKEN = "e3a1f0c6d24b5c81ff7e0d3a6b9c4d2e"
    private const val ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
    private const val UPLOAD_CHUNK = 1024

    fun deviceNonce(): String =
        (1..16).map { ALPHABET[Random.nextInt(ALPHABET.length)] }.joinToString("")

    fun safeNonce(): ByteArray = ByteArray(12).also { SecureRandom().nextBytes(it) }

    fun legacySeal(payload: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("Blowfish/CBC/PKCS5Padding")
        return cipher.doFinal(payload)
    }

    fun vaultSeal(payload: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
        return cipher.doFinal(payload)
    }

    fun aeadSeal(payload: ByteArray, key: ByteArray, nonce: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(Cipher.ENCRYPT_MODE, javax.crypto.spec.SecretKeySpec(key, "ChaCha20"), javax.crypto.spec.IvParameterSpec(nonce))
        return cipher.doFinal(payload)
    }

    fun legacyKeyPair(): java.security.KeyPair {
        val generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(1024)
        return generator.generateKeyPair()
    }

    fun wrapForBackend(payload: ByteArray, key: java.security.PublicKey): ByteArray {
        val cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        return cipher.doFinal(payload)
    }
}
