using System;
using System.Security.Cryptography;

namespace Payments.Legacy;

public static class LegacySigning
{
    private static readonly byte[] StaticIv = new byte[] { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 };

    public static byte[] LegacySign(byte[] data, RSA rsa)
    {
        return rsa.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);
    }

    public static byte[] StrongSign(byte[] data, RSA rsa)
    {
        return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
    }

    public static byte[] LegacyHash(byte[] data)
    {
        using var md5 = MD5.Create();
        return md5.ComputeHash(data);
    }

    public static byte[] MakeIv()
    {
        return RandomNumberGenerator.GetBytes(16);
    }

    public static int MakeJitter()
    {
        return new Random(DateTime.Now.Ticks).Next(1000);
    }
}
