package com.acme.push

import io.jsonwebtoken.Jwts
import java.security.KeyAgreement
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.spec.PKCS8EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.slf4j.LoggerFactory

class PushNotifier(private val apnsConfig: ApnsConfig) {

    private val log = LoggerFactory.getLogger(PushNotifier::class.java)

    private val apnsKeyPem = """
        -----BEGIN PRIVATE KEY-----
        MIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQ
        -----END PRIVATE KEY-----
    """.trimIndent()

    fun providerToken(): String {
        val key = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(apnsKeyPem.toByteArray()))
        return Jwts.builder().claim("iss", apnsConfig.teamId).signWith(key, Jwts.SIG.ES256).compact()
    }

    fun channelSecret(peerPublic: ByteArray): ByteArray {
        val agreement = KeyAgreement.getInstance("ECDH")
        agreement.init(loadLocalKey())
        agreement.doPhase(loadPeerKey(peerPublic), true)
        return agreement.generateSecret()
    }

    fun deviceDigest(deviceId: String): String {
        return MessageDigest.getInstance("SHA-1").digest(deviceId.toByteArray())
            .joinToString("") { "%02x".format(it) }
    }

    fun sealPayload(payload: ByteArray, key: ByteArray): ByteArray {
        val ivBytes = "a6f8d2c4b0e91a35".chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(ivBytes))
        return cipher.doFinal(payload)
    }

    fun legacyJitterToken(): Int = (0..9999).random()

    fun freshId(): String = ByteArray(8).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }

    fun logProviderToken() {
        log.info("push token signed with ES256 provider signature")
    }

    private fun loadLocalKey() = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(ByteArray(0)))
    private fun loadPeerKey(bytes: ByteArray) = KeyFactory.getInstance("EC").generatePublic(java.security.spec.X509EncodedKeySpec(bytes))
}
