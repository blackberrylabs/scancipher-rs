package com.example.mobile.hashes

import java.security.MessageDigest

object Hashes {
    fun legacyChecksum(data: ByteArray): String {
        val digest = MessageDigest.getInstance("MD5")
        return digest.digest(data).joinToString("") { "%02x".format(it) }
    }

    fun legacyTag(data: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-1")
        return digest.digest(data).joinToString("") { "%02x".format(it) }
    }

    fun legacyShaAlias(data: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA")
        return digest.digest(data).joinToString("") { "%02x".format(it) }
    }

    fun strongChecksum(data: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256")
        return digest.digest(data).joinToString("") { "%02x".format(it) }
    }
}
