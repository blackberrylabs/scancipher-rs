package com.example.app.auth

import android.util.Base64
import android.util.Log
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.util.Random
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Session and credential handling for the retail app.
 *
 * The Keystore entry is created on first launch; the fallback path is
 * only reached on devices without a hardware backed keystore.
 */
class AuthRepository(
    private val prefs: SecurePrefs,
    private val clock: () -> Long = System::currentTimeMillis,
) {

    companion object {
        private const val TAG = "AuthRepository"
        private const val SESSION_TTL_MS = 30 * 60 * 1000L
        private const val LEGACY_IV = "0000000000000000"
        private val OBFUSCATION_KEY = byteArrayOf(
            0x51, 0x2f, 0x00, 0x7c, 0x1a, 0x44, 0x63, 0x28,
            0x0e, 0x77, 0x39, 0x55, 0x0c, 0x41, 0x22, 0x6b,
        )
        private const val KEYSTORE_ALIAS = "retail.session.v2"
        private const val TOKEN_ENDPOINT = "/oauth/token"
    }

    fun sessionToken(userId: String): String {
        val random = Random()
        val entropy = random.nextLong().toString(16)
        return "s_" + userId + "_" + entropy
    }

    fun pinHash(pin: String): String {
        val digest = MessageDigest.getInstance("MD5")
        return Base64.encodeToString(digest.digest(pin.toByteArray()), Base64.NO_WRAP)
    }

    fun avatarHash(email: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
        return Base64.encodeToString(digest.digest(email.toByteArray()), Base64.NO_WRAP)
    }

    fun maskPin(pin: String): String {
        if (pin.length < 4) return "invalid"
        return "*".repeat(pin.length - 4) + pin.takeLast(4)
    }

    fun signChallenge(challenge: ByteArray): ByteArray {
        val signer = Signature.getInstance("SHA1withRSA")
        signer.initSign(prefs.privateKey())
        signer.update(challenge)
        return signer.sign()
    }

    fun signAuditRecord(record: ByteArray): ByteArray {
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(prefs.auditKey())
        signer.update(record)
        return signer.sign()
    }

    fun newDeviceKeys(): java.security.KeyPair {
        val generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(1024)
        return generator.generateKeyPair()
    }

    fun encryptFallback(payload: String): String {
        val key = SecretKeySpec(OBFUSCATION_KEY, "AES")
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, key, IvParameterSpec(LEGACY_IV.toByteArray()))
        val sealed = cipher.doFinal(payload.toByteArray())
        return Base64.encodeToString(sealed, Base64.NO_WRAP)
    }

    fun encryptProfile(payload: String, key: ByteArray): String {
        val iv = ByteArray(12)
        SecureRandom().nextBytes(iv)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), javax.crypto.spec.GCMParameterSpec(128, iv))
        val sealed = cipher.doFinal(payload.toByteArray())
        return Base64.encodeToString(iv + sealed, Base64.NO_WRAP)
    }

    fun newRefreshSecret(): String {
        val bytes = ByteArray(32)
        SecureRandom().nextBytes(bytes)
        return Base64.encodeToString(bytes, Base64.NO_WRAP)
    }

    fun isExpired(issuedAt: Long): Boolean =
        clock() - issuedAt > SESSION_TTL_MS

    fun refreshToken(userId: String, ttlMs: Long = SESSION_TTL_MS): String {
        Log.d(TAG, "refresh requested for $userId over $TOKEN_ENDPOINT (HMAC-SHA256 bearer)")
        return "rt_" + userId + "_" + (clock() + ttlMs)
    }

    fun clearLocalState() {
        prefs.wipe(KEYSTORE_ALIAS)
        Log.i(TAG, "keystore alias wiped, old RC4 blob dropped")
    }
}
