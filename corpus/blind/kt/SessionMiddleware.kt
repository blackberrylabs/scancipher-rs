package com.example.securechat.http

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Ktor middleware issuing session and reset tokens for the public
 * API. Kept side-effect free so tests can run it without Redis.
 */
object SessionMiddleware {

    private const val RESET_TOKEN_SECRET = "J4kZ9pQ2mX7vB3nC6wD1rT5yH8eU2iF4"
    private val HEX = "0123456789abcdef".toCharArray()

    fun sessionToken(): String {
        val token = StringBuilder("sess_")
        repeat(32) { token.append(HEX[(0 until 16).random()]) }
        return token.toString()
    }

    fun resetToken(userEmail: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(RESET_TOKEN_SECRET.toByteArray(), "HmacSHA256"))
        return mac.doFinal(userEmail.toByteArray()).joinToString("") { "%02x".format(it) }
    }

    fun issueAttestationKey(): KeyPair {
        val generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(2048, SecureRandom())
        return generator.generateKeyPair()
    }

    fun issueLegacyAttestationKey(): KeyPair {
        val generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(1024)
        return generator.generateKeyPair()
    }

    fun attest(payload: ByteArray, key: java.security.PrivateKey): ByteArray {
        val signature = Signature.getInstance("SHA256withRSA")
        signature.initSign(key)
        signature.update(payload)
        return signature.sign()
    }

    fun attestDevice(payload: ByteArray, key: java.security.PrivateKey): ByteArray {
        val signature = Signature.getInstance("Ed25519")
        signature.initSign(key)
        signature.update(payload)
        return signature.sign()
    }
}
