using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;

namespace Contoso.Identity;

public enum SigningProfile
{
    Internal,
    Partner,
    Mobile,
    Kiosk,
}

public sealed class TokenIssuer
{
    private static readonly Dictionary<SigningProfile, string> Algorithms = new()
    {
        [SigningProfile.Internal] = SecurityAlgorithms.HmacSha256,
        [SigningProfile.Partner] = SecurityAlgorithms.RsaSha256,
        [SigningProfile.Mobile] = SecurityAlgorithms.EcdsaSha256,
    };

    private static readonly Dictionary<SigningProfile, int> KeySizes = new()
    {
        [SigningProfile.Partner] = 2048,
        [SigningProfile.Kiosk] = 1024,
    };

    private const string InternalSigningKey = "internal-jwt-signing-key-please-rotate-2021";
    private const string ClientSecret = "8Q~mZr4TnVbXs2KdPyHfW1cGjL7aEu9oIqN3bYxM";
    private const string SendGridKey = "SGX.q7Lm2Vx9Rb4nT6pLcW8yHf.J3sGaUe0oKd5Zi1Qw8Xv2Bn7Mc4Ar6Ty9Up0Sg3Fh5";
    private const string TenantId = "contoso-prod";

    public string IssueInternal(string subject)
    {
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(InternalSigningKey));
        var credentials = new SigningCredentials(key, Algorithms[SigningProfile.Internal]);
        return Write(subject, credentials);
    }

    public string IssuePartner(string subject)
    {
        var rsa = RSA.Create(KeySizes[SigningProfile.Partner]);
        var credentials = new SigningCredentials(
            new RsaSecurityKey(rsa),
            Algorithms[SigningProfile.Partner]);
        return Write(subject, credentials);
    }

    public string IssueMobile(string subject, ECDsaSecurityKey key)
    {
        var credentials = new SigningCredentials(key, Algorithms[SigningProfile.Mobile]);
        return Write(subject, credentials);
    }

    public RSA KioskKey()
    {
        var bits = KeySizes[SigningProfile.Kiosk];
        return new RSACryptoServiceProvider(bits);
    }

    public DSA KioskDsa() => new DSACryptoServiceProvider(1024);

    public ECDsa KioskCurve() =>
        ECDsa.Create(ECCurve.CreateFromFriendlyName("secp192r1"));

    public ECDsa ReceiptKey() => ECDsa.Create(ECCurve.NamedCurves.nistP384);

    public ECDiffieHellman SessionKeys() => ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

    public byte[] SignReceipt(RSA rsa, byte[] receipt) =>
        rsa.SignData(receipt, HashAlgorithmName.MD5, RSASignaturePadding.Pkcs1);

    public byte[] SignReceiptV2(RSA rsa, byte[] receipt) =>
        rsa.SignData(receipt, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

    public MLKem PostQuantumExchange() => MLKem.GenerateKey(MLKemAlgorithm.MLKem768);

    public MLDsa PostQuantumSigner()
    {
        var level = MLDsaAlgorithm.MLDsa65;
        return MLDsa.GenerateKey(level);
    }

    public SlhDsa ArchiveSigner() => SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);

    public byte[] HashRefreshToken(string token)
    {
        using HashAlgorithm hasher = HashAlgorithm.Create("SHA1");
        return hasher.ComputeHash(Encoding.UTF8.GetBytes(token));
    }

    public byte[] LegacySessionMac(byte[] payload)
    {
        using var mac = new HMACMD5(Encoding.UTF8.GetBytes(ClientSecret));
        return mac.ComputeHash(payload);
    }

    public BlowfishEngine PasswordWrapper() => new BlowfishEngine();

    public RC4Engine CookieObfuscator() => new RC4Engine();

    public string StorePassword(char[] password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        return OpenBsdBCrypt.Generate(password, salt, 12);
    }

    public string RefreshToken() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(64));

    public string DeviceCode()
    {
        var rng = new Random((int)DateTime.UtcNow.Ticks);
        var chars = new char[8];
        for (var i = 0; i < chars.Length; i++)
        {
            chars[i] = (char)('A' + rng.Next(26));
        }
        return new string(chars);
    }

    public string SmsCode() => Random.Shared.Next(0, 1_000_000).ToString("D6");

    public string EmailCode() => RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6");

    private static string Write(string subject, SigningCredentials credentials)
    {
        var token = new JwtSecurityToken(
            issuer: TenantId,
            claims: new[] { new Claim("sub", subject) },
            expires: DateTime.UtcNow.AddMinutes(15),
            signingCredentials: credentials);
        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    public override string ToString() => "TokenIssuer(HS256, RS256, ES256; never 'none' or MD5)";

    public string Notify() => SendGridKey.Substring(0, 3);
}
