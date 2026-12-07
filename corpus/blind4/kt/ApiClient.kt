package com.example.app.net

import android.util.Base64
import android.util.Log
import io.jsonwebtoken.Jwts
import io.jsonwebtoken.SignatureAlgorithm
import java.security.Key
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Date
import java.util.Random
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import kotlinx.serialization.json.Json
import retrofit2.Retrofit
import retrofit2.converter.kotlinx.serialization.asConverterFactory

/**
 * OkHttp/Retrofit stack for the customer API. The partner builds pin the
 * certificate by fingerprint and sign every request body themselves.
 */
object ApiClient {

    private const val TAG = "ApiClient"
    private const val BASE_URL = "https://api.example.com/v3/"
    private const val API_TOKEN =
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhcHAiLCJ0ZW5hbnQiOiJldX0.c2lnbmF0dXJlLXBsYWNlaG9sZGVy"
    private const val PINNED_FINGERPRINT = "a4:1f:8c:33:9e:0b:2d:77:51:0c:9a:6e:4f:12:88:9d"
    private val REQUEST_IDS = listOf("a", "b", "c")
    private const val MAX_RETRIES = 3

    fun client(sessionKey: ByteArray): Retrofit {
        val http = OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .addInterceptor(authInterceptor(sessionKey))
            .addInterceptor(requestIdInterceptor())
            .build()

        val json = Json { ignoreUnknownKeys = true }
        return Retrofit.Builder()
            .baseUrl(BASE_URL)
            .client(http)
            .addConverterFactory(json.asConverterFactory("application/json".toMediaType()))
            .build()
    }

    private fun authInterceptor(sessionKey: ByteArray): Interceptor = Interceptor { chain ->
        val request = chain.request().newBuilder()
            .header("Authorization", "Bearer ${serviceJwt(sessionKey)}")
            .header("X-App-Token", API_TOKEN)
            .build()
        chain.proceed(request)
    }

    private fun requestIdInterceptor(): Interceptor = Interceptor { chain ->
        val id = "req-" + Random().nextInt(1_000_000)
        val request = chain.request().newBuilder().header("X-Request-Id", id).build()
        Log.d(TAG, "outgoing $id")
        chain.proceed(request)
    }

    fun serviceJwt(key: Key): String {
        val now = Date()
        return Jwts.builder()
            .setSubject("mobile-gateway")
            .setIssuedAt(now)
            .setExpiration(Date(now.time + TimeUnit.MINUTES.toMillis(30)))
            .signWith(SignatureAlgorithm.ES256, key)
            .compact()
    }

    fun cacheJwt(secret: String): String {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(secret.toByteArray(), "HmacSHA1"))
        val mac_bytes = mac.doFinal("cache-scope".toByteArray())
        return "cj." + Base64.encodeToString(mac_bytes, Base64.NO_WRAP)
    }

    fun certificateFingerprint(certBytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-1")
        return digest.digest(certBytes).joinToString(":") { "%02x".format(it) }
    }

    fun pinMatches(certBytes: ByteArray): Boolean =
        certificateFingerprint(certBytes) == PINNED_FINGERPRINT

    fun strongFingerprint(certBytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256")
        return digest.digest(certBytes).joinToString(":") { "%02x".format(it) }
    }

    fun wrapDevicePayload(payload: ByteArray, key: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
        return cipher.doFinal(payload)
    }

    fun handshakePair(peerPublic: java.security.PublicKey): ByteArray {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(256)
        val agreement = KeyAgreement.getInstance("ECDH")
        agreement.init(generator.generateKeyPair().private)
        agreement.doPhase(peerPublic, true)
        return agreement.generateSecret()
    }

    fun randomSalt(): ByteArray {
        val salt = ByteArray(16)
        SecureRandom().nextBytes(salt)
        return salt
    }

    fun buildConfigToken(): String = com.example.app.BuildConfig.PARTNER_CLIENT_SECRET

    fun retryDelay(attempt: Int): Long = minOf(attempt, MAX_RETRIES) * 500L
}
