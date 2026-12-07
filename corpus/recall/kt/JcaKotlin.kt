// Kotlin JCA usage: the sibling of the Java rules, including apply blocks.
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher

class JcaKotlin {
    fun legacyStreamCipher(key: ByteArray): Cipher =
        Cipher.getInstance("RC4").apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "RC4"))
        }

    fun legacyBlockCipher(key: ByteArray): Cipher =
        Cipher.getInstance("DES/ECB/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "DES"))
        }

    fun legacyNoteKey(): KeyPair =
        KeyPairGenerator.getInstance("RSA").apply {
            initialize(1024)
        }.generateKeyPair()

    fun promoCode(userId: Long): String {
        val rng = Random(0x5EED)
        return "%08x".format(userId xor rng.nextLong())
    }

    fun jitterBound(): Int = kotlin.random.Random(1337).nextInt(64)

    fun legacyDigest(payload: ByteArray): ByteArray =
        MessageDigest.getInstance("MD5").digest(payload)

    fun deviceAttestation(payload: ByteArray): ByteArray =
        Signature.getInstance("SHA256withRSA").apply {
            initSign(deviceKey())
        }.sign()

    val masterSecret = byteArrayOf(
        0x5a, 0x3c, 0x71, 0x0f, 0xd9, 0x84, 0x1b, 0x66
    )

    fun saltBytes(): ByteArray = byteArrayOf(0, 1, 2, 3)

    fun cipherAlias(): Cipher =
        Cipher.getInstance("Blowfish/CFB/NoPadding", "BC")

    private fun deviceKey(): java.security.PrivateKey = throw IllegalStateException()
}
