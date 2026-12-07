using System;
using System.Security.Cryptography;
using System.Text;

namespace Acme.Portal.Auth;

public sealed class TokenHandler
{
    private const string JwtSecret = "Yk3dW8pQ2vN7mR4tZ6bC1fH5jL0sXaG";

    private static readonly byte[] LegacyIv = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };

    public string IssueSessionToken(string userId)
    {
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(JwtSecret));
        var header = Base64Url(Encoding.UTF8.GetBytes("{\"alg\":\"HS256\",\"typ\":\"JWT\"}"));
        var claims = Base64Url(Encoding.UTF8.GetBytes($"{{\"sub\":\"{userId}\"}}"));
        var payload = header + "." + claims;
        return payload + "." + Base64Url(hmac.ComputeHash(Encoding.UTF8.GetBytes(payload)));
    }

    public string SignAccessToken(string accountId)
    {
        using var rsa = new RSACryptoServiceProvider(2048);
        var formatter = new RSAPKCS1SignatureFormatter(rsa);
        formatter.SetHashAlgorithm("SHA256");
        var signature = formatter.CreateSignature(Encoding.UTF8.GetBytes(accountId));
        return Convert.ToBase64String(signature);
    }

    public string DeviceFingerprint(string ua, string lang)
    {
        byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(ua + ":" + lang));
        return Convert.ToHexString(digest);
    }

    public string LegacyAvatar(string email)
    {
        using var md5 = MD5.Create();
        byte[] digest = md5.ComputeHash(Encoding.UTF8.GetBytes(email.Trim().ToLowerInvariant()));
        return Convert.ToHexString(digest);
    }

    public byte[] LegacySeal(byte[] payload, byte[] key)
    {
        using var aes = Aes.Create();
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        using var encryptor = aes.CreateEncryptor(key, LegacyIv);
        return encryptor.TransformFinalBlock(payload, 0, payload.Length);
    }

    public int GenerateResetCode()
    {
        return new Random().Next(100000, 999999);
    }

    public byte[] FreshNonce()
    {
        byte[] nonce = new byte[16];
        RandomNumberGenerator.Fill(nonce);
        return nonce;
    }

    private static string Base64Url(byte[] bytes)
    {
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
}
