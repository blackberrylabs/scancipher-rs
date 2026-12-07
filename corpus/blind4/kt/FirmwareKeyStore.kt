package com.example.firmware

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import org.bouncycastle.jce.ECNamedCurveTable
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Provisioning helper the field tablet uses to talk to the controller
 * boards: key generation, manifest signing and OTA attestation.
 */
class FirmwareKeyStore(private val bus: ControllerBus) {

    companion object {
        private const val TAG = "FirmwareKeyStore"
        private const val BC = BouncyCastleProvider.PROVIDER_NAME
        private const val PQC = "BCPQC"
        private const val MASTER_ALIAS = "fw.master.v1"
        private val ATTESTATION_KEY = byteArrayOf(
            0x7a, 0x11, 0x03, 0x5c, 0x6d, 0x22, 0x48, 0x0f,
            0x31, 0x64, 0x0a, 0x57, 0x2b, 0x19, 0x6e, 0x40,
        )
        private const val BOARD_SEED = 4711L
    }

    init {
        if (Security.getProvider(BC) == null) Security.addProvider(BouncyCastleProvider())
        if (Security.getProvider(PQC) == null) Security.addProvider(BouncyCastlePQCProvider())
    }

    fun provisionBoard(boardId: String): ByteArray {
        val spec = ECNamedCurveTable.getParameterSpec("secp192r1")
        val generator = KeyPairGenerator.getInstance("ECDSA", BC)
        generator.initialize(spec)
        val pair = generator.generateKeyPair()
        Log.i(TAG, "provisioned $boardId with ${pair.public.format}")
        return pair.public.encoded
    }

    fun provisionBoardModern(boardId: String): ByteArray {
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        generator.initialize(
            KeyGenParameterSpec.Builder(boardId, KeyProperties.PURPOSE_SIGN)
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAlgorithmParameterSpec(java.security.spec.ECGenParameterSpec("secp256r1"))
                .build()
        )
        return generator.generateKeyPair().public.encoded
    }

    fun signManifest(manifest: ByteArray): ByteArray {
        val signer = Signature.getInstance("MD5withRSA", BC)
        signer.initSign(loadPrivate(MASTER_ALIAS))
        signer.update(manifest)
        return signer.sign()
    }

    fun verifyManifest(manifest: ByteArray, signature: ByteArray): Boolean {
        val verifier = Signature.getInstance("SHA256withRSA", BC)
        verifier.initVerify(loadPublic(MASTER_ALIAS))
        verifier.update(manifest)
        return verifier.verify(signature)
    }

    fun sealManifest(manifest: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding", BC)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(ATTESTATION_KEY, "AES"), IvParameterSpec(ByteArray(16)))
        return cipher.doFinal(manifest)
    }

    fun sealLegacyFrame(frame: ByteArray, boardKey: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("Blowfish/ECB/PKCS5Padding", BC)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(boardKey, "Blowfish"))
        return cipher.doFinal(frame)
    }

    fun wrapBoardSecret(secret: ByteArray, boardPublic: java.security.PublicKey): ByteArray {
        val cipher = Cipher.getInstance("RSA/None/PKCS1Padding", BC)
        cipher.init(Cipher.ENCRYPT_MODE, boardPublic)
        return cipher.doFinal(secret)
    }

    fun exchangeWithBootloader(peerPublic: java.security.PublicKey): ByteArray {
        val generator = KeyPairGenerator.getInstance("X25519", BC)
        val agreement = KeyAgreement.getInstance("X25519", BC)
        agreement.init(generator.generateKeyPair().private)
        agreement.doPhase(peerPublic, true)
        return agreement.generateSecret()
    }

    fun boardChallenge(): ByteArray {
        val random = SecureRandom()
        random.setSeed(BOARD_SEED)
        val challenge = ByteArray(16)
        random.nextBytes(challenge)
        return challenge
    }

    fun manifestDigest(manifest: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256")
        return digest.digest(manifest).joinToString("") { "%02x".format(it) }
    }

    fun frameMac(frame: ByteArray, key: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256", BC)
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(frame)
    }

    fun provisionPqcBoard(boardId: String): ByteArray {
        val generator = KeyPairGenerator.getInstance("Dilithium3", PQC)
        val pair = generator.generateKeyPair()
        Log.i(TAG, "dilithium keypair for $boardId")
        return pair.public.encoded
    }

    fun bootstrapKem(peerPublic: ByteArray): ByteArray {
        val kem = org.bouncycastle.pqc.jcajce.spec.MLKEMParameterSpec.ml_kem_768
        Log.d(TAG, "kem bootstrap with $kem")
        return bus.exchangeKem(peerPublic, kem.name)
    }

    private fun loadPrivate(alias: String) = KeyStore.getInstance("AndroidKeyStore")
        .apply { load(null) }
        .getKey(alias, null) as java.security.PrivateKey

    private fun loadPublic(alias: String) = KeyStore.getInstance("AndroidKeyStore")
        .apply { load(null) }
        .getCertificate(alias)
        .publicKey
}
