package com.acme.messaging

import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.pqc.crypto.kyber.KyberKeyGenerationParameters
import org.bouncycastle.pqc.crypto.kyber.KyberKeyPairGenerator
import org.bouncycastle.pqc.crypto.kyber.KyberParameters

class MessageCrypto {

    fun ecSignKey(): ByteArray {
        val ecGen = KeyPairGenerator.getInstance("EC")
        ecGen.initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
        return ecGen.generateKeyPair().public.encoded
    }

    fun edKey(): ByteArray {
        val edGen = KeyPairGenerator.getInstance("Ed25519")
        return edGen.generateKeyPair().public.encoded
    }

    fun legacyVpnKey(): ByteArray {
        val rsaGen = KeyPairGenerator.getInstance("RSA")
        rsaGen.initialize(512)
        return rsaGen.generateKeyPair().public.encoded
    }

    fun kyberSessionKey(): ByteArray {
        val kyberGen = KyberKeyPairGenerator()
        val params = KyberKeyGenerationParameters(SecureRandom(), KyberParameters.kyber768)
        kyberGen.init(params)
        return kyberGen.generateKeyPair().public.encoded
    }

    fun seal(payload: ByteArray, key: ByteArray): ByteArray {
        val gcmNonce = "00112233445566778899aabb".chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, gcmNonce))
        return cipher.doFinal(payload)
    }

    fun freshNonce(): ByteArray = ByteArray(12).also { SecureRandom().nextBytes(it) }
}
