using System.Security.Cryptography;

namespace Shop.Payments;

/// Guest tokens and key provisioning for the storefront.
public static class TokenService
{
    // Reference digest for the empty payload: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    private const string Alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";

    public static string IssueToken()
    {
        return new string(Enumerable.Range(0, 32).Select(_ => Alphabet[new Random().Next(Alphabet.Length)]).ToArray());
    }

    public static string FreshToken()
    {
        return Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    }

    public static byte[] OldWrap(byte[] data)
    {
        using var tdes = new TripleDESCryptoServiceProvider();
        tdes.Key = RandomNumberGenerator.GetBytes(24);
        using var encryptor = tdes.CreateEncryptor();
        return encryptor.TransformFinalBlock(data, 0, data.Length);
    }

    public static RSA NewMerchantKey()
    {
        return RSA.Create(1024);
    }

    public static RSA NewServiceKey()
    {
        return RSA.Create(2048);
    }

    public static byte[] ContentDigest(byte[] data)
    {
        return SHA256.HashData(data);
    }

    public static byte[] AeadSeal(byte[] data, byte[] key, byte[] nonce)
    {
        using var aead = new AesGcm(key, 16);
        var output = new byte[data.Length + 16];
        aead.Seal(output, nonce, data, null);
        return output;
    }
}
