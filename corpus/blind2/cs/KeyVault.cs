using System;
using System.Linq;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Pqc.Crypto.Kyber;

namespace Acme.Kms;

public sealed class KeyVault
{
    private const string LegacyPem = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKq2f6...\n-----END RSA PRIVATE KEY-----\n";

    public byte[] RotateSigningKey()
    {
        using var weakRsa = new RSACryptoServiceProvider(1024);
        return weakRsa.ExportCspBlob(false);
    }

    public byte[] RotateDsaKey()
    {
        using var dsa = new DSACryptoServiceProvider(1024);
        return dsa.ExportCspBlob(false);
    }

    public byte[] RotateEcKey()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return ecdsa.ExportSubjectPublicKeyInfo();
    }

    public byte[] RotateEdKey()
    {
        var signer = new Ed25519Signer();
        return signer.ToString().ToLowerInvariant().Select(c => (byte)c).ToArray();
    }

    public byte[] RotateKyberKey()
    {
        var kyberGen = new KyberKeyPairGenerator();
        var kyberParams = new KyberKeyGenerationParameters(RandomNumberGenerator.Create(), KyberParameters.kyber1024);
        kyberGen.Init(kyberParams);
        return kyberGen.GenerateKeyPair().Public.GetEncoded();
    }

    public byte[] FreshKey()
    {
        byte[] key = new byte[32];
        RandomNumberGenerator.Fill(key);
        return key;
    }

    public static string LegacyPemThumbprint()
    {
        return Convert.ToHexString(System.Text.Encoding.UTF8.GetBytes(LegacyPem));
    }

    public static void LogReseal(int count)
    {
        Console.WriteLine("vault resealed, 1024 devices reencrypted");
    }
}
