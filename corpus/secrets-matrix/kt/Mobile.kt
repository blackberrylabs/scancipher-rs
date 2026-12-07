// Secret-binding matrix, Kotlin.

private const val SESSION_SECRET = "portal-session-secret-2018"
private val SIGNER_KEY_BYTES = byteArrayOf(
    0x53, 0x65, 0x63, 0x72, 0x65, 0x74, 0x21, 0x21,
    0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x21
)
private val API_HMAC_KEY = "network-key-2020".toByteArray(Charsets.UTF_8)

private const val KEY_NAME = "session cookie slot"
private const val TOKEN_ENV = "TOKEN_URL"
private const val SAMPLE_SECRET = "changeme"
