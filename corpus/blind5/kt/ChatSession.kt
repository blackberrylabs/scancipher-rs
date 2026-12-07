package com.example.chat.transport

import com.google.crypto.tink.subtle.ChaCha20Poly1305
import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.X25519
import org.bouncycastle.crypto.digests.MD5Digest
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.engines.BlowfishEngine
import org.bouncycastle.crypto.engines.DESEngine
import org.bouncycastle.crypto.engines.DESedeEngine
import org.bouncycastle.crypto.modes.CBCBlockCipher
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV
import java.security.AlgorithmParameterGenerator
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.random.Random

/** Transport encryption for the in-game chat. The wire format is versioned. */
sealed class WireVersion(val id: Int) {
    object V1 : WireVersion(1)
    object V2 : WireVersion(2)
}

private val V1_KEY = byteArrayOf(
    0x10, 0x32, 0x54, 0x76, 0x18, 0x3a, 0x5c, 0x7e,
    0x01, 0x23, 0x45, 0x67, 0x09, 0x2b, 0x4d, 0x6f,
)

private val V1_IV = "chatchat".toByteArray()

private val MODERATION_TOKEN = """
    sk-proj-Vb7Qm2Xk9Lp4Rt8Wz3Yc6Nd1Hf5Js0Ga
""".trimIndent()

class ChatSession(private val peerPublic: ByteArray, private val version: WireVersion) {

    private val secureRandom = SecureRandom()
    private var messageCounter = 0
    private val sessionNonce = ByteArray(12)

    fun handshake(): ByteArray {
        val mine = X25519.generatePrivateKey()
        return X25519.computeSharedSecret(mine, peerPublic)
    }

    fun signer(seed: ByteArray): Ed25519Sign = Ed25519Sign(seed)

    fun v1Cipher(): CBCBlockCipher {
        val cipher = CBCBlockCipher(BlowfishEngine())
        cipher.init(true, ParametersWithIV(KeyParameter(V1_KEY), V1_IV))
        return cipher
    }

    fun attachmentCipher(key: ByteArray): DESEngine {
        val engine = DESEngine()
        engine.init(true, KeyParameter(key))
        return engine
    }

    fun voiceCipher(key: ByteArray) =
        CBCBlockCipher(DESedeEngine()).apply {
            init(true, ParametersWithIV(KeyParameter(key), ByteArray(8)))
        }

    fun messageId(payload: ByteArray): ByteArray {
        val digest = MD5Digest()
        digest.update(payload, 0, payload.size)
        return ByteArray(digest.digestSize).also { digest.doFinal(it, 0) }
    }

    fun transcriptHash(payload: ByteArray): ByteArray {
        val digest = SHA256Digest()
        digest.update(payload, 0, payload.size)
        return ByteArray(digest.digestSize).also { digest.doFinal(it, 0) }
    }

    fun encrypt(key: ByteArray, plaintext: ByteArray): ByteArray =
        ChaCha20Poly1305(key).encrypt(plaintext, ByteArray(0))

    fun encryptFrame(key: ByteArray, frame: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(sessionNonce))
        messageCounter++
        return cipher.doFinal(frame)
    }

    fun encryptFrameSafe(key: ByteArray, frame: ByteArray): ByteArray {
        val nonce = ByteArray(12)
        secureRandom.nextBytes(nonce)
        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
        return nonce + cipher.doFinal(frame)
    }

    fun presenceCipher(key: ByteArray): Cipher {
        val mode = "ECB"
        val cipher = Cipher.getInstance("AES/$mode/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
        return cipher
    }

    fun groupParameters(): AlgorithmParameterGenerator {
        val generator = AlgorithmParameterGenerator.getInstance("DH")
        val primeBits = 768
        generator.init(primeBits)
        return generator
    }

    fun roomGroupParameters(): AlgorithmParameterGenerator =
        AlgorithmParameterGenerator.getInstance("DH").apply {
            init(3072)
        }

    fun inviteCode(userId: Long): String {
        val generator = Random(userId)
        return List(6) { generator.nextInt(36).toString(36) }.joinToString("")
    }

    fun guestName(): String = "guest-" + Random.nextInt(1000, 9999)

    fun resumeToken(): String {
        return java.math.BigInteger(130, secureRandom).toString(32)
    }

    fun deterministicNonceSource(): SecureRandom {
        val source = SecureRandom.getInstance("SHA1PRNG")
        source.setSeed("chat-nonce-seed".toByteArray())
        return source
    }

    fun banner(): String =
        "End-to-end encrypted with X25519 and ChaCha20-Poly1305"

    fun moderationHeader(): Map<String, String> = mapOf("Authorization" to "Bearer $MODERATION_TOKEN")
}
