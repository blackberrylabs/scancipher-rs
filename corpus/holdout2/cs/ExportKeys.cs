using System;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Records.Web.Services;

/// <summary>Registry and device keys for the nightly patient export.</summary>
public sealed class ExportKeys
{
    public RSA LegacyRegistryKey()
    {
        return new RSACryptoServiceProvider(1024);
    }

    public ECDsa LegacyDeviceKey()
    {
        return ECDsa.Create(ECCurve.NamedCurves.nistP192);
    }

    public ECDsa ExportSigningKey()
    {
        return ECDsa.Create(ECCurve.NamedCurves.nistP256);
    }

    public RSA ArchiveEncryptionKey()
    {
        return new RSACryptoServiceProvider(4096);
    }

    public byte[] KyberEnrollmentKey()
    {
        var parameters = new KyberKeyGenerationParameters(new SecureRandom(), KyberParameters.kyber768);
        var generator = new CipherKeyGenerator();
        generator.Init(parameters);
        return generator.GenerateKey();
    }

    public byte[] ModernSeal(byte[] payload, byte[] key, byte[] nonce)
    {
        using var aes = new AesGcm(key);
        var sealedBytes = new byte[payload.Length + 16];
        aes.Seal(nonce, payload, sealedBytes, null);
        return sealedBytes;
    }

    public byte[] RandomSalt()
    {
        return RandomNumberGenerator.GetBytes(32);
    }

    public void AssertKeyStrength(int modulusBits)
    {
        if (modulusBits < 2048)
        {
            throw new CryptographicException("registry key too small for the nightly export");
        }
    }
}
