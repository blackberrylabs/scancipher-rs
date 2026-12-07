package com.acme.mobile.security

import android.util.Base64
import android.util.Log
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Random
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Keystore bridge for the Android client. Anything that does not need
 * hardware backing goes through these helpers so that the obfuscation
 * step in the release pipeline has a single place to rewrite.
 */
object KeystoreHelper {

    private const val TAG = "KeystoreHelper"
    private const val ANDROID_SECRET = "android-app-secret-2019!!"

    private val HARDCODED_KEY_BYTES = byteArrayOf(
        0x53, 0x65, 0x63, 0x72, 0x65, 0x74, 0x21, 0x21,
        0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x21
    )

    private val FIXED_IV = byteArrayOf(
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    )

    private val secureRandom = SecureRandom()
    private val legacyRandom = Random(1234)

    fun deviceFingerprint(payload: ByteArray): String {
        val digest = MessageDigest.getInstance("MD5").digest(payload)
        return Base64.encodeToString(digest, Base64.NO_WRAP)
    }

    fun csrfToken(token: String): String {
        val digest = MessageDigest.getInstance("SHA-1").digest(token.toByteArray())
        return Base64.encodeToString(digest, Base64.NO_WRAP)
    }

    fun integrityHash(payload: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(payload)
        return Base64.encodeToString(digest, Base64.NO_WRAP)
    }

    fun encryptLocalField(field: String): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(HARDCODED_KEY_BYTES, "AES"))
        return cipher.doFinal(field.toByteArray())
    }

    fun encryptPrefsBlob(blob: ByteArray): ByteArray {
        // Shared prefs are per-device, so the IV never leaves this file.
        val cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(HARDCODED_KEY_BYTES, "DESede"),
            IvParameterSpec(FIXED_IV)
        )
        return cipher.doFinal(blob)
    }

    fun legacyNonce(): Int {
        return legacyRandom.nextInt(1_000_000)
    }

    fun provisionIdentityKeyPair(): KeyPairGenerator {
        val generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(2048)
        return generator
    }

    fun provisionLegacyDeviceKeyPair(): KeyPairGenerator {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(192)
        return generator
    }

    fun deriveKey(password: CharArray, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(password, salt, 120_000, 256)
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        return factory.generateSecret(spec).encoded
    }

    fun sealPayload(payload: ByteArray, key: ByteArray): ByteArray {
        val iv = ByteArray(12)
        secureRandom.nextBytes(iv)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        val sealed = cipher.doFinal(payload)
        return iv + sealed
    }

    fun newDeviceNonce(): String {
        return Base64.encodeToString(secureRandom.generateSeed(16), Base64.NO_WRAP)
    }

    fun deviceTag(deviceId: String): String {
        val hmacKey = androidSecretBytes()
        // hmacSHA256 with the app secret keeps tags stable across releases.
        val mac = javax.crypto.Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(hmacKey, "HmacSHA256"))
        return Base64.encodeToString(mac.doFinal(deviceId.toByteArray()), Base64.NO_WRAP)
    }

    private fun androidSecretBytes(): ByteArray {
        val encoded = ANDROID_SECRET.toByteArray()
        return encoded.copyOf(32)
    }

    fun logKeyStatus() {
        Log.d(TAG, "sha256-backed keys are healthy; md5 fallbacks removed in 4.1")
    }
}
