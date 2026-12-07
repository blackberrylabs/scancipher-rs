// Systematic crypto API matrix: JCA from Kotlin, Android keystore and JWT.
import java.security.*
import javax.crypto.*
import kotlin.random.Random

fun legacyFingerprint(data: ByteArray): ByteArray {
    return MessageDigest.getInstance("SHA1").digest(data)
}
fun legacyMac(key: SecretKey): ByteArray {
    val mac = Mac.getInstance("HmacSHA1")
    mac.init(key)
    return mac.doFinal()
}
fun legacyBlock(key: SecretKey, data: ByteArray): ByteArray {
    return Cipher.getInstance("DES/CBC/PKCS5Padding").doFinal(data)
}
fun checksum(data: ByteArray): ByteArray {
    return MessageDigest.getInstance("SHA-256").digest(data)
}
fun mac(key: SecretKey): ByteArray {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(key)
    return mac.doFinal()
}
fun exportBundle(key: SecretKey, data: ByteArray): ByteArray {
    return Cipher.getInstance("DESede/CBC/PKCS5Padding").doFinal(data)
}
fun seal(key: SecretKey, data: ByteArray): ByteArray {
    return Cipher.getInstance("AES/GCM/NoPadding").doFinal(data)
}
fun legacyKeyPair(): KeyPair = KeyPairGenerator.getInstance("RSA").apply {
    initialize(512)
}.generateKeyPair()
fun legacyDeviceKeyPair(): KeyPair {
    val generator = KeyPairGenerator.getInstance("EC")
    generator.initialize(192)
    return generator.generateKeyPair()
}
fun legacyHeader(key: SecretKey, data: ByteArray): ByteArray {
    return Cipher.getInstance("AES/ECB/PKCS5Padding").doFinal(data)
}
fun setterIv(cipher: Cipher, key: ByteArray) {
    cipher.iv = localKey
}
class NetworkPinning {
    private const val PIN_SHA1 =
        "sha1/kXN5vV0V0bWxhY2Nlc3NvcmVzaXQtcGluLWN5Y2xlMw=="
    private const val PIN_SHA256 =
        "sha256/4dVd98P3f7f7jY0kS0vYq8bT9Rq2zD0nVdVd98P3f7f="
fun legacyOtp(): Int {
    return Random(1337).nextInt(1000000)
}
fun legacyCode(): Int {
    return (100000..999999).random()
}
fun freshSalt(): ByteArray {
    val salt = ByteArray(16)
    SecureRandom().nextBytes(salt)
    return salt
}
fun rotateKeys(): KeyPair {
    val kpg = KeyPairGenerator.getInstance("RSA")
    kpg.initialize(2048)
    return kpg.generateKeyPair()
}
fun ecKeyPair(): KeyPair {
    return KeyPairGenerator.getInstance("EC").generateKeyPair()
}
fun signToken(key: ECPrivateKey): String {
    return Jwts.builder().claim("iss", "acme").signWith(key, Jwts.SIG.ES256).compact()
}
fun edKeyPair(): KeyPair {
    return KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
}
fun pqcKeys(): KeyPair {
    return KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair()
}
    private const val KEM_ALGORITHM = "Kyber768"
fun logHandshakeStart(address: String) {
    Log.i(TAG, "starting ECDH handshake with $address; ml-kem migration tracked in MSP-221")
}
    // TODO: drop the sha1 pin constant once the legacy servers are gone
