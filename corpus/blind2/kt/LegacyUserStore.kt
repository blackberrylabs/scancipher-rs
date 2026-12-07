package com.acme.users.legacy

import java.security.MessageDigest
import java.util.Random
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

class LegacyUserStore {

    private val fixedIv = byteArrayOf(7, 34, 12, 89, 45, 23, 90, 16)

    fun verifyLegacyPassword(stored: String, candidate: String): Boolean {
        val md5 = MessageDigest.getInstance("MD5")
        return md5.digest(candidate.toByteArray()).joinToString("") { "%02x".format(it) } == stored
    }

    fun decryptLegacyRc4(blob: ByteArray, key: ByteArray): ByteArray {
        val rc4 = Cipher.getInstance("ARCFOUR")
        rc4.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "ARCFOUR"))
        return rc4.doFinal(blob)
    }

    fun decryptTripleDes(blob: ByteArray, key: ByteArray): ByteArray {
        val des3 = Cipher.getInstance("DESede/CBC/PKCS5Padding")
        des3.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "DESede"), IvParameterSpec(fixedIv))
        return des3.doFinal(blob)
    }

    fun decryptBlowfish(blob: ByteArray, key: ByteArray): ByteArray {
        val blowfish = Cipher.getInstance("Blowfish/ECB/PKCS5Padding")
        blowfish.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "Blowfish"))
        return blowfish.doFinal(blob)
    }

    fun decryptAesKs(blob: ByteArray, key: ByteArray): ByteArray {
        val aes = Cipher.getInstance("AES/ECB/PKCS5Padding")
        aes.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"))
        return aes.doFinal(blob)
    }

    fun stretchPassword(password: CharArray, salt: ByteArray): ByteArray {
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        return factory.generateSecret(PBEKeySpec(password, salt, 120000, 256)).encoded
    }

    fun legacySalt(): ByteArray {
        val value = Random().nextLong()
        return value.toString().toByteArray()
    }

    fun modernChecksum(payload: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(payload).joinToString("") { "%02x".format(it) }
}
