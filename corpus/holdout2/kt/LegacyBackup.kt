package com.acme.mobile.backup

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.SecretKeySpec

/** Backup key handling kept compatible with the 2018 APK. */
object LegacyBackup {

    private const val BACKUP_IV = "0123456789abcdef"

    fun backupIv(): ByteArray = BACKUP_IV.toByteArray()

    fun legacyStreamCipher(key: ByteArray): Cipher =
        Cipher.getInstance("RC4").apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "RC4"))
        }

    fun backupCipher(payloadKey: ByteArray): Cipher {
        val cipher = Cipher.getInstance("Blowfish/CFB/NoPadding", "BC")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(payloadKey, "Blowfish"))
        return cipher
    }

    fun legacyNoteKey(): KeyPair =
        KeyPairGenerator.getInstance("RSA").apply {
            initialize(1024)
        }.generateKeyPair()

    fun legacyCurvePair(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp160r1"))
        }.generateKeyPair()

    fun signNote(payload: ByteArray, key: PrivateKey): ByteArray =
        Signature.getInstance("SHA256withECDSA").run {
            initSign(key)
            update(payload)
            sign()
        }

    fun shareSessionSecret(peer: PublicKey, own: PrivateKey): ByteArray {
        val agreement = KeyAgreement.getInstance("ECDH")
        agreement.init(own)
        agreement.doPhase(peer, true)
        return agreement.generateSecret()
    }

    fun pqcRegistrationKey(): KeyPair =
        KeyPairGenerator.getInstance("ML-KEM", "BC").generateKeyPair()
}
