package com.acme.mobile.net

import com.auth0.jwt.JWT
import okhttp3.CertificatePinner
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * TLS pinning, request signing and the retry/backoff helpers for the
 * mobile client. Pins are rotated by the release checklist every quarter.
 */
object NetworkPinning {

    private const val API_HOST = "api.acme.dev"
    private const val MOBILE_API_KEY = "mobile_live_b7c4d2e9f1a08377"
    private const val PIN_SHA256 =
        "sha256/4dVd98P3f7f7jY0kS0vYq8bT9Rq2zD0nVdVd98P3f7f="
    private const val PIN_SHA1 =
        "sha1/kXN5vV0V0bWxhY2Nlc3NvcmVzaXQtcGluLWN5Y2xlMw=="

    private val KEY_BYTES = "network-key-2020".toByteArray(Charsets.UTF_8)
    private val FIXED_IV = byteArrayOf(
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
        0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f
    )

    private val secureRandom = SecureRandom()

    fun buildPinner(): CertificatePinner {
        return CertificatePinner.Builder()
            .add(API_HOST, PIN_SHA256)
            .add(API_HOST, PIN_SHA1)
            .build()
    }

    fun jitterBackoffMillis(): Long {
        val jitter = (100..900).random()
        return jitter.toLong() + 1_000L
    }

    fun signRequest(claims: Map<String, String>): String {
        val builder = JWT.create().withIssuer("mobile-client")
        claims.forEach { (k, v) -> builder.withClaim(k, v) }
        val esKey = KeyStore.getInstance("AndroidKeyStore")
            .let { store -> store.getKey("jwt-es-key", null) }
        return builder.sign(com.auth0.jwt.algorithms.Algorithm.ECDSA256(null, esKey as java.security.interfaces.ECPrivateKey))
    }

    fun legacyEnvelope(body: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(KEY_BYTES, "AES"))
        return cipher.doFinal(body)
    }

    fun legacyArchiveSeal(archive: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("Blowfish")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(KEY_BYTES, "Blowfish"),
            IvParameterSpec(FIXED_IV.copyOf(8))
        )
        return cipher.doFinal(archive)
    }

    fun legacyObfuscate(payload: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("ARCFOUR")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(KEY_BYTES, "ARCFOUR"))
        return cipher.doFinal(payload)
    }

    fun sealRequestBody(body: ByteArray, key: ByteArray): ByteArray {
        val iv = ByteArray(12)
        secureRandom.nextBytes(iv)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return iv + cipher.doFinal(body)
    }

    fun deriveSessionSecret(peerKey: java.security.PublicKey, keyPair: java.security.KeyPair): ByteArray {
        val agreement = KeyAgreement.getInstance("ECDH")
        agreement.init(keyPair.private)
        agreement.doPhase(peerKey, true)
        return agreement.generateSecret()
    }

    fun provisionRetryKeys(): KeyPairGenerator {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(256)
        return generator
    }

    fun provisionMlDsaKeys(): KeyPairGenerator {
        val generator = KeyPairGenerator.getInstance("ML-DSA-65", "BC")
        return generator
    }

    fun freshState(): String {
        return java.util.UUID.randomUUID().toString()
    }

    fun apiAuthHeader(): String {
        return "Bearer $MOBILE_API_KEY"
    }

    fun randomChallenge(): ByteArray {
        val challenge = ByteArray(32)
        secureRandom.nextBytes(challenge)
        return challenge
    }
}
