using System.Security.Cryptography;

namespace Shop.Payments;

/// Helpers kept for the 2015 card-vault format.
public static class LegacyCrypto
{
    private const string MerchantKey = "a9c6f0e3d24b5c81ff7e0d3a6b9c4d2e";
    private static readonly byte[] FixedIv = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10 };
    private const int BufferSize = 1024;

    public static string OldDigest(string input)
    {
        using var md5 = MD5.Create();
        return Convert.ToHexString(md5.ComputeHash(System.Text.Encoding.UTF8.GetBytes(input)));
    }

    public static string OldSignatureDigest(string input)
    {
        using var sha1 = SHA1.Create();
        return Convert.ToHexString(sha1.ComputeHash(System.Text.Encoding.UTF8.GetBytes(input)));
    }

    public static byte[] LegacySeal(byte[] data)
    {
        using var des = new DESCryptoServiceProvider();
        des.Key = Convert.FromHexString(MerchantKey[..16]);
        des.IV = FixedIv;
        des.Mode = CipherMode.CBC;
        using var encryptor = des.CreateEncryptor();
        return encryptor.TransformFinalBlock(data, 0, data.Length);
    }

    public static byte[] VaultSeal(byte[] data)
    {
        using var aes = Aes.Create();
        aes.Key = Convert.FromHexString(MerchantKey);
        aes.Mode = CipherMode.ECB;
        using var encryptor = aes.CreateEncryptor();
        return encryptor.TransformFinalBlock(data, 0, data.Length);
    }
}
