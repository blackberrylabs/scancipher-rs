package com.example.securechat.crypto

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Local message crypto for the securechat client. Backups import
 * through the legacy paths; the day-to-day path is AES-GCM.
 */
object CryptoBox {

    private val LEGACY_KEY = "bK7mQ2xV9wR4pL8nZ3tE6cY1uH5dA0fS".toByteArray()
    private val LEGACY_IV = byteArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15)

    fun legacyFingerprint(partnerId: String): String {
        val digest = MessageDigest.getInstance("MD5")
        return digest.digest(partnerId.toByteArray()).joinToString("") { "%02x".format(it) }
    }

    fun legacySha1(blob: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-1")
        return digest.digest(blob)
    }

    fun checksum(blob: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        return digest.digest(blob)
    }

    fun decryptBackup(blob: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(LEGACY_KEY, "DESede"), IvParameterSpec(LEGACY_IV))
        return cipher.doFinal(blob)
    }

    fun decryptLegacyRoom(blob: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(LEGACY_KEY, "AES"))
        return cipher.doFinal(blob)
    }

    fun seal(plaintext: ByteArray, key: ByteArray): Pair<ByteArray, ByteArray> {
        val nonce = ByteArray(12)
        SecureRandom().nextBytes(nonce)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        return cipher.doFinal(plaintext) to nonce
    }

    fun tag(payload: ByteArray, key: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(payload)
    }
}
