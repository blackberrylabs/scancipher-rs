package com.acme.mobile.ble

import android.bluetooth.le.ScanResult
import android.util.Log
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Random
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Provisions new field sensors over BLE. The handshake mirrors the
 * firmware implementation in sensor-provisioning-c v3 so both sides
 * must stay in sync; the release checklist has a manual test for it.
 */
object BleProvisioning {

    private const val TAG = "BleProv"

    private val PROVISION_KEY_BYTES = byteArrayOf(
        0x9a, 0x41, 0x7b, 0x22, 0x18, 0x0c, 0xd3, 0x54,
        0x66, 0x2f, 0x91, 0x03, 0xeb, 0x77, 0xc8, 0x40
    )

    private val PROVISION_IV = byteArrayOf(
        0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08,
        0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x00
    )

    private val provisionRandom = Random()
    private val secureRandom = SecureRandom()

    fun encryptHandshake(handshake: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("DES/CBC/PKCS5Padding")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(PROVISION_KEY_BYTES.copyOf(8), "DES"),
            IvParameterSpec(PROVISION_IV.copyOf(8))
        )
        return cipher.doFinal(handshake)
    }

    fun fingerprint(deviceId: String): String {
        val digest = MessageDigest.getInstance("MD5").digest(deviceId.toByteArray())
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun nonceForDevice(): ByteArray {
        val nonce = ByteArray(16)
        provisionRandom.nextBytes(nonce)
        return nonce
    }

    fun legacyConfigWrap(config: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(PROVISION_KEY_BYTES, "AES"))
        return cipher.doFinal(config)
    }

    fun provisionLegacyKeys(): KeyPairGenerator {
        val generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(1024)
        return generator
    }

    fun provisionKemKeys(): KeyPairGenerator {
        val generator = KeyPairGenerator.getInstance("ML-KEM-768", "BC")
        return generator
    }

    fun deriveLinkSecret(peerKey: java.security.PublicKey, ownPair: java.security.KeyPair): ByteArray {
        val agreement = KeyAgreement.getInstance("ECDH")
        agreement.init(ownPair.private)
        agreement.doPhase(peerKey, true)
        return agreement.generateSecret()
    }

    fun sealTelemetry(telemetry: ByteArray, key: ByteArray): ByteArray {
        val iv = ByteArray(12)
        secureRandom.nextBytes(iv)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        return iv + cipher.doFinal(telemetry)
    }

    fun integrityDigest(payload: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(payload)
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun tokenHeaderValue(): String {
        val token = System.getenv("BLE_PROVISION_TOKEN") ?: "prov-live-2f6c8e11b4"
        return "Bearer $token"
    }

    fun describeResult(result: ScanResult): String {
        return "device ${result.device.address} seen at ${result.timestampNanos}"
    }

    fun logHandshakeStart(address: String) {
        Log.i(TAG, "starting ECDH handshake with $address; ML-KEM migration tracked in MSP-221")
    }
}
