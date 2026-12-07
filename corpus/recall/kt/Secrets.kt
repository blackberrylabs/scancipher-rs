package com.example.mobile.config

object Secrets {
    const val API_KEY: String = "sk_live_51H8xQkZYZYgHeN7mKxQpLwR2vYd4B"
    private const val DB_PASSWORD = "hunter2-android-2019"
    private val serviceApiKey: String? = System.getenv("SERVICE_API_KEY")

    val legacyKeyMaterial = """
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6
-----END RSA PRIVATE KEY-----
    """.trimIndent()

    fun apiKey(): String = API_KEY
}
