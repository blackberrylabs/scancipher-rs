package com.example.mdm.enroll

import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import io.ktor.server.application.call
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.post
import org.apache.commons.codec.digest.HmacAlgorithms
import org.apache.commons.codec.digest.HmacUtils
import org.bouncycastle.jce.ECNamedCurveTable
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import java.util.Random as JavaRandom

data class EnrollmentRequest(val serial: String, val model: String, val csr: String)
data class EnrollmentResponse(val deviceId: String, val token: String, val claimCode: String)

data class FleetProfile(
    val curve: String,
    val rsaBits: Int,
    val macName: String,
)

private val profiles = mapOf(
    "handheld" to FleetProfile(curve = "secp256r1", rsaBits = 2048, macName = "HmacSHA256"),
    "scanner" to FleetProfile(curve = "secp160r1", rsaBits = 1024, macName = "HmacMD5"),
)

class EnrollmentService(
    private val publicKey: RSAPublicKey,
    private val privateKey: RSAPrivateKey,
) {
    private val enrollmentSecret = "fleet-enroll-9aQ2xL7mVt"
    private val adminToken = System.getenv("MDM_ADMIN_TOKEN")
    private val weakRandom = JavaRandom(4242L)
    private val strongRandom = SecureRandom()

    fun tag(profileName: String, payload: ByteArray): ByteArray {
        val profile = profiles.getValue(profileName)
        val mac = Mac.getInstance(profile.macName)
        mac.init(SecretKeySpec(enrollmentSecret.toByteArray(), profile.macName))
        return mac.doFinal(payload)
    }

    fun scannerTag(payload: ByteArray): ByteArray {
        val name = profiles.getValue("scanner").macName
        val mac = Mac.getInstance(name)
        mac.init(SecretKeySpec(enrollmentSecret.toByteArray(), name))
        return mac.doFinal(payload)
    }

    fun apacheTag(payload: String): String =
        HmacUtils(HmacAlgorithms.HMAC_SHA_1, enrollmentSecret).hmacHex(payload)

    fun apacheTagModern(payload: String): String =
        HmacUtils(HmacAlgorithms.HMAC_SHA_256, enrollmentSecret).hmacHex(payload)

    fun scannerKeys() = KeyPairGenerator.getInstance("RSA").let { generator ->
        generator.initialize(profiles.getValue("scanner").rsaBits)
        generator.generateKeyPair()
    }

    fun handheldKeys() = KeyPairGenerator.getInstance("RSA").let { generator ->
        generator.initialize(profiles.getValue("handheld").rsaBits)
        generator.generateKeyPair()
    }

    fun scannerCurve() =
        ECNamedCurveTable.getParameterSpec(profiles.getValue("scanner").curve)

    fun tunnelKeys() = KeyPairGenerator.getInstance("XDH").apply {
        initialize(java.security.spec.NamedParameterSpec.X448)
    }.generateKeyPair()

    fun identityKeys() =
        KeyPairGenerator.getInstance("Ed25519").generateKeyPair()

    fun kemKeys() =
        KeyPairGenerator.getInstance("ML-KEM-1024").generateKeyPair()

    fun firmwareVerifier(): Signature =
        Signature.getInstance("ML-DSA-65")

    fun longTermVerifier(): Signature {
        val name = "SPHINCSPlus"
        return Signature.getInstance(name, "BCPQC")
    }

    fun issueToken(deviceId: String): String {
        val algorithm = Algorithm.RSA256(publicKey, privateKey)
        return JWT.create()
            .withIssuer("mdm")
            .withSubject(deviceId)
            .sign(algorithm)
    }

    fun issueScannerToken(deviceId: String): String =
        JWT.create()
            .withSubject(deviceId)
            .sign(Algorithm.HMAC256("scanner-shared-secret"))

    fun deviceId(request: EnrollmentRequest): String {
        val material = "${request.serial}:${request.model}"
        return MessageDigest.getInstance("SHA-1")
            .digest(material.toByteArray())
            .take(10)
            .joinToString("") { "%02x".format(it) }
    }

    fun csrFingerprint(csr: String): ByteArray =
        MessageDigest.getInstance("SHA3-256").digest(csr.toByteArray())

    fun claimCode(): String {
        val alphabet = "ABCDEFGHJKMNPQRSTVWXYZ0123456789"
        return buildString {
            repeat(8) { append(alphabet[weakRandom.nextInt(alphabet.length)]) }
        }
    }

    fun recoveryCode(): String {
        val bytes = ByteArray(10)
        strongRandom.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    fun wifiPassword(): String = (1..12)
        .map { ('a'..'z').random() }
        .joinToString("")

    fun rolloutBucket(serial: String): Int = serial.hashCode().mod(100)
}

fun Route.enrollment(service: EnrollmentService) {
    post("/enroll") {
        val request = call.receive<EnrollmentRequest>()
        val id = service.deviceId(request)
        call.application.environment.log.info("enrolling $id (SHA-1 ids kept for old fleet)")
        call.respond(EnrollmentResponse(id, service.issueToken(id), service.claimCode()))
    }
}
