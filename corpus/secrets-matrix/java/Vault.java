import java.nio.charset.StandardCharsets;

/** Secret-binding matrix, Java. */
public final class Vault {
    private static final String SESSION_SECRET = "portal-session-secret-2018";
    private static final byte[] LOCAL_CACHE_KEY =
        "local-cache-key!".getBytes(StandardCharsets.UTF_8);
    private static final byte[] SIGNER_KEY_BYTES = {
        0x4e, 0x6f, 0x74, 0x41, 0x52, 0x65, 0x61, 0x6c,
        0x4b, 0x65, 0x79, 0x21, 0x21, 0x21, 0x24, 0x24
    };
    private static final String SIGNING_PASSWORD = "pdf-signer-vault-passphrase";

    private static final String KEY_ID = "latest-user-key-id";
    private static final String TOKEN_URL = "https://api.internal.example/v1";
    private static final String PUBLIC_KEY_HEADER = "-----BEGIN PUBLIC KEY-----";
}
