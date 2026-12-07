// Bouncy Castle .NET engines and the .NET key providers, legacy paths.
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Digests;
using System.Security.Cryptography;

public static class BouncyLegacy
{
    private static readonly byte[] LegacyKey = {
        0x4d, 0x6f, 0x92, 0x33, 0xb8, 0xd1, 0x07, 0xac,
        0x51, 0xe4, 0x88, 0x2f, 0x0c, 0x97, 0x6a, 0xde
    };

    public static byte[] StreamSeal(byte[] payload, byte[] key)
    {
        var engine = new RC4Engine();
        engine.Init(true, new KeyParameter(key));
        var output = new byte[payload.Length];
        engine.ProcessBytes(payload, 0, payload.Length, output, 0);
        return output;
    }

    public static byte[] BlockSeal(byte[] payload, byte[] key)
    {
        var engine = new DesEngine();
        engine.Init(true, new KeyParameter(key));
        var output = new byte[payload.Length];
        engine.ProcessBytes(payload, 0, payload.Length, output, 0);
        return output;
    }

    public static byte[] ArchiveSeal(byte[] payload, byte[] key)
    {
        var engine = new DesEdeEngine();
        engine.Init(true, new KeyParameter(key));
        var output = new byte[payload.Length];
        engine.ProcessBytes(payload, 0, payload.Length, output, 0);
        return output;
    }

    public static byte[] BackupSeal(byte[] payload, byte[] key)
    {
        var engine = new BlowfishEngine();
        engine.Init(true, new KeyParameter(key));
        var output = new byte[payload.Length];
        engine.ProcessBytes(payload, 0, payload.Length, output, 0);
        return output;
    }

    public static byte[] LegacyTag(byte[] payload)
    {
        var digest = new MD5Digest();
        var output = new byte[digest.GetDigestSize()];
        digest.BlockUpdate(payload, 0, payload.Length);
        digest.DoFinal(output, 0);
        return output;
    }

    public static byte[] LegacyChecksum(byte[] payload)
    {
        var digest = new Sha1Digest();
        var output = new byte[digest.GetDigestSize()];
        digest.BlockUpdate(payload, 0, payload.Length);
        digest.DoFinal(output, 0);
        return output;
    }

    public static AsymmetricCipherKeyPair RsaPair()
    {
        var generator = new RsaKeyPairGenerator();
        generator.Init(new KeyGenerationParameters(new SecureRandom(), 2048));
        return generator.GenerateKeyPair();
    }

    public static AsymmetricCipherKeyPair EcPair()
    {
        var generator = new ECKeyPairGenerator();
        generator.Init(new KeyGenerationParameters(new SecureRandom(), 256));
        return generator.GenerateKeyPair();
    }

    public static RSA RegistryKey()
    {
        return new RSACryptoServiceProvider(512);
    }

    public static ECDsa DeviceKey()
    {
        return ECDsa.Create(ECCurve.NamedCurves.nistP192);
    }

    public static ECDsa MeterKey()
    {
        return ECDsa.Create(ECCurve.NamedCurves.brainpoolP160r1);
    }

    public static DSA MeterSigningKey()
    {
        return new DSACryptoServiceProvider(1024);
    }

    public static RSA ArchiveKey()
    {
        return new RSACryptoServiceProvider(4096);
    }

    // Modern references: none of the lines below carry a finding.
    public static byte[] ModernTag(byte[] payload)
    {
        return SHA256.HashData(payload);
    }

    public static byte[] ModernSeal(byte[] key, byte[] nonce, byte[] payload)
    {
        using var gcm = new AesGcm(key, 16);
        var ciphertext = new byte[payload.Length];
        gcm.Encrypt(nonce, payload, ciphertext, null);
        return ciphertext;
    }

    public static byte[] ModernSalt()
    {
        return RandomNumberGenerator.GetBytes(32);
    }

    public static byte[] PaddingTable()
    {
        var payloadPadding = new byte[] { 1, 2, 3, 4 };
        return payloadPadding;
    }

    public static int[] KeyCodeMap()
    {
        var keyCodeValues = new int[] { 10, 20, 30 };
        return keyCodeValues;
    }
}
