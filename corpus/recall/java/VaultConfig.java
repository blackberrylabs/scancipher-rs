package com.example.payments.vault;

public final class VaultConfig {
    private static final String ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE";
    private static final String DB_PASSWORD = "changeme-prod-2019";
    private static final String JWT_SECRET = "jwt-signing-secret-9f27e3";
    private static final String SERVICE_API_KEY = System.getenv("SERVICE_API_KEY");

    private VaultConfig() {
    }

    public static String legacyPrivateMaterial() {
        return "-----BEGIN RSA PRIVATE KEY-----\n"
                + "MIIEpAIBAAKCAQEA0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e\n"
                + "-----END RSA PRIVATE KEY-----";
    }

    public static String accessKey() {
        return ACCESS_KEY;
    }
}
