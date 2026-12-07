package com.example.mobile.crypto

import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

object Crypto {
    fun encryptProfile(plaintext: ByteArray): ByteArray {
        val key = SecretKeySpec("1234567890abcdef".toByteArray(), "AES")
        val cipher = Cipher.getInstance("AES")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        return cipher.doFinal(plaintext)
    }

    fun legacyEncrypt(plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("DES/CBC/PKCS5Padding")
        val key = SecretKeySpec("legacy8".toByteArray(), "DES")
        cipher.init(Cipher.ENCRYPT_MODE, key, IvParameterSpec("ivvector".toByteArray()))
        return cipher.doFinal(plaintext)
    }

    fun tripleEncrypt(plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec("triplekey123456".toByteArray(), "DESede"), IvParameterSpec("staticiv".toByteArray()))
        return cipher.doFinal(plaintext)
    }

    fun legacyBlowfish(plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("Blowfish")
        return cipher.doFinal(plaintext)
    }

    fun sealOrder(plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        return cipher.doFinal(plaintext)
    }
}
