package com.shop.android.prefs

import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

object SecurePrefs {
    private const val FIXED_IV = "0123456789abcdef"
    private val ivSpec = IvParameterSpec(FIXED_IV.toByteArray())

    fun checksum(value: String): String =
        MessageDigest.getInstance("MD5").digest(value.toByteArray())
            .joinToString("") { "%02x".format(it) }

    fun legacyDigest(value: String): ByteArray =
        MessageDigest.getInstance("SHA-1").digest(value.toByteArray())

    fun contentHash(value: String): String =
        MessageDigest.getInstance("SHA-256").digest(value.toByteArray())
            .joinToString("") { "%02x".format(it) }

    fun seal(value: String, key: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), ivSpec)
        return cipher.doFinal(value.toByteArray())
    }
}
