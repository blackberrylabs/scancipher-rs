using System.Text;

// Secret-binding matrix, C#.
public static class Vault
{
    private const string VaultApiKey = "vault_live_83ba1f7d";
    private const string SigningPassword = "pdf-signer-vault-passphrase";
    private static readonly byte[] VaultKeyBytes =
    {
        0x51, 0x48, 0x33, 0x7a, 0x1d, 0x6e, 0x21, 0x4c,
        0x8f, 0x22, 0x5b, 0x19, 0x9a, 0x0e, 0x3d, 0x77
    };

    private const string KeyId = "latest-user-key-id";
    private const string TokenUrl = "https://api.internal.example/v1";
    private const string PasswordPlaceholder = "changeme";
}
