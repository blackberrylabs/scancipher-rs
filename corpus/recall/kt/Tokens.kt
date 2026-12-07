package com.example.mobile.tokens

import java.security.SecureRandom
import java.util.UUID
import kotlin.random.Random

object Tokens {
    private const val ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"

    fun makeResetToken(): String {
        return buildString {
            repeat(32) { append(ALPHABET[Random.nextInt(ALPHABET.length)]) }
        }
    }

    fun makeJitterMs(): Int {
        val jitter = (Math.random() * 500).toInt()
        return jitter
    }

    fun makeSalt(): ByteArray {
        val salt = ByteArray(16)
        SecureRandom().nextBytes(salt)
        return salt
    }

    fun makeRequestId(): String {
        return UUID.randomUUID().toString()
    }
}
