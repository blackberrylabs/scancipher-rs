using System;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;
using Org.BouncyCastle.Crypto.Agreement;

namespace Acme.Api;

public sealed class ApiAuth
{
    private const string HmacKey = "w7Qm4Lt8Rn2Bv6Cy1Hf5Gj0Za9Kd3Px";

    public string SignRequest(string method, string path, string body)
    {
        var keyBytes = Convert.FromBase64String(Environment.GetEnvironmentVariable("REQUEST_MAC") ?? "");
        using var mac = new HMACSHA256(keyBytes);
        return Convert.ToHexString(mac.ComputeHash(System.Text.Encoding.UTF8.GetBytes(method + path + body)));
    }

    public byte[] LegacySharedSecret(byte[] peerPublic)
    {
        var agreement = new X25519Agreement();
        agreement.Init(RandomNumberGenerator.GetBytes(32));
        return agreement.CalculateAgreement(peerPublic);
    }

    public string IssueDeviceToken(string deviceId)
    {
        using var rsa = new RSACryptoServiceProvider(2048);
        var creds = new SigningCredentials(new RsaSecurityKey(rsa), SecurityAlgorithms.RsaSha256);
        var handler = new JwtSecurityTokenHandler();
        var descriptor = new SecurityTokenDescriptor
        {
            SigningCredentials = creds,
            Claims = new Dictionary<string, object> { { "device_id", deviceId } },
        };
        return handler.WriteToken(handler.CreateToken(descriptor));
    }

    public byte[] LegacyIv() => Convert.FromHexString("00112233445566778899aabb");

    public string LegacyStateToken()
    {
        return new Random().Next(100000, 999999).ToString("X");
    }

    public string RotateEndpoint()
    {
        var uri = new Uri("https://api.acme.dev/v2/crypto/rotate");
        return uri.ToString();
    }

    private string hmacFallback(string payload)
    {
        using var mac = new HMACSHA256(Convert.FromBase64String(HmacKey));
        return Convert.ToBase64String(mac.ComputeHash(System.Text.Encoding.UTF8.GetBytes(payload)));
    }
}
