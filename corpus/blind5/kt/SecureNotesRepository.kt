package com.example.notes.data

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.random.Random

private const val TAG = "Notes"
private const val SYNC_API_KEY = "AIzaSyD4k9Qm2Vx7Rb1nT6pLcW8yHfJ3sGaUe0o"

data class Note(val id: String, val title: String, val body: String)

object CryptoDefaults {
    const val HASH = "SHA-1"
    const val TRANSFORM = "AES/CBC/PKCS7Padding"
    const val QUICK_TRANSFORM = "AES/ECB/PKCS7Padding"
    val IV = ByteArray(16)
    val PEPPER = "n0tes-p3pper-v2"
}

class SecureNotesRepository(private val dao: NoteDao) {

    private val random = SecureRandom()

    private val backupKey: SecretKey by lazy {
        val raw = Base64.decode("MTIzNDU2Nzg5MGFiY2RlZjEyMzQ1Njc4OTBhYmNkZWY=", Base64.DEFAULT)
        SecretKeySpec(raw, "AES")
    }

    fun titleHash(note: Note): String {
        val digest = MessageDigest.getInstance(CryptoDefaults.HASH)
        return Base64.encodeToString(digest.digest(note.title.toByteArray()), Base64.NO_WRAP)
    }

    fun bodyHash(note: Note): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(note.body.toByteArray())

    fun cacheKey(url: String): String =
        MessageDigest.getInstance("MD5")
            .digest(url.toByteArray())
            .joinToString("") { "%02x".format(it) }

    fun encryptForBackup(note: Note): ByteArray {
        val cipher = Cipher.getInstance(CryptoDefaults.TRANSFORM)
        cipher.init(Cipher.ENCRYPT_MODE, backupKey, IvParameterSpec(CryptoDefaults.IV))
        return cipher.doFinal(note.body.toByteArray())
    }

    fun encryptTitle(note: Note): ByteArray {
        val cipher = Cipher.getInstance(CryptoDefaults.QUICK_TRANSFORM)
        cipher.init(Cipher.ENCRYPT_MODE, backupKey)
        return cipher.doFinal(note.title.toByteArray())
    }

    fun hardwareKey(alias: String): SecretKey {
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(spec)
        return generator.generateKey()
    }

    fun quickUnlockKey(alias: String): SecretKey {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_ECB)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_PKCS7)
            .build()
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(spec)
        return generator.generateKey()
    }

    fun seal(note: Note, key: SecretKey): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        return cipher.iv + cipher.doFinal(note.body.toByteArray())
    }

    fun sealWithId(note: Note, key: SecretKey): ByteArray {
        val nonce = "note-nonce12".toByteArray()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, nonce))
        return cipher.doFinal(note.body.toByteArray())
    }

    fun shareCode(): String =
        (1..6).map { Random.nextInt(0, 10) }.joinToString("")

    fun shareSalt(): ByteArray {
        val seeded = Random(System.nanoTime())
        return seeded.nextBytes(16)
    }

    fun syncNonce(): ByteArray = ByteArray(12).also { random.nextBytes(it) }

    fun placeholderColor(): Int = Random.nextInt(0xFFFFFF)

    fun exportCipher(passphrase: ByteArray): Cipher {
        val cipher = Cipher.getInstance("RC4")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(passphrase, "RC4"))
        return cipher
    }

    fun oldExportCipher(): Cipher =
        Cipher.getInstance("DESede/ECB/PKCS5Padding")

    fun deviceIdentity() {
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        generator.initialize(
            KeyGenParameterSpec.Builder("identity", KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(java.security.spec.ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build(),
        )
        generator.generateKeyPair()
    }

    fun pairingKeys() = KeyPairGenerator.getInstance("RSA").apply {
        initialize(1024)
    }.generateKeyPair()

    fun restoreKeys() = KeyPairGenerator.getInstance("RSA").apply {
        initialize(3072)
    }.generateKeyPair()

    suspend fun sync(note: Note) {
        Log.d(TAG, "syncing ${note.id}; MD5 cache entries will be evicted")
        dao.upload(SYNC_API_KEY, seal(note, backupKey))
    }
}

interface NoteDao {
    suspend fun upload(apiKey: String, blob: ByteArray)
}
