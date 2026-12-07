namespace Payments.Config;

public static class Secrets
{
    private const string ApiKey = "AKIAIOSFODNN7EXAMPLE";
    private const string DbPassword = "changeme-dotnet-2019";
    private const string JwtSecret = "jwt-signing-secret-77e2c9a4";
    private static readonly string ServiceApiKey = Environment.GetEnvironmentVariable("SERVICE_API_KEY");

    public const string LegacyKeyMaterial =
        "-----BEGIN RSA PRIVATE KEY-----\n"
        + "MIIEpAIBAAKCAQEA5a7c9e1b3d5f7a9c1e3b5d7f9a1c3e5b7d9f1a3c5e7b9d\n"
        + "-----END RSA PRIVATE KEY-----";

    public static string CurrentApiKey()
    {
        return ApiKey;
    }
}
