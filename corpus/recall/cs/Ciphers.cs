using System.Security.Cryptography;
using System.Text;

namespace Payments.Vault;

public static class Ciphers
{
    public static byte[] EncryptProfile(byte[] plaintext)
    {
        byte[] key = Encoding.UTF8.GetBytes("1234567890abcdef");
        using var aes = Aes.Create();
        aes.Mode = CipherMode.ECB;
        aes.Key = key;
        aes.IV = new byte[16];
        using var encryptor = aes.CreateEncryptor();
        return encryptor.TransformFinalBlock(plaintext, 0, plaintext.Length);
    }

    public static byte[] LegacyEncrypt(byte[] plaintext)
    {
        using var des = new DESCryptoServiceProvider();
        des.Key = Encoding.UTF8.GetBytes("legacy8b");
        des.IV = Encoding.UTF8.GetBytes("ivvector");
        using var encryptor = des.CreateEncryptor();
        return encryptor.TransformFinalBlock(plaintext, 0, plaintext.Length);
    }

    public static byte[] TripleEncrypt(byte[] plaintext)
    {
        using var tripleDes = new TripleDESCryptoServiceProvider();
        tripleDes.Key = Encoding.UTF8.GetBytes("triplekey123456789");
        tripleDes.IV = Encoding.UTF8.GetBytes("staticiv");
        using var encryptor = tripleDes.CreateEncryptor();
        return encryptor.TransformFinalBlock(plaintext, 0, plaintext.Length);
    }

    public static byte[] SealOrder(byte[] plaintext, byte[] key)
    {
        var nonce = RandomNumberGenerator.GetBytes(12);
        using var gcm = new AesGcm(key, 16);
        var ciphertext = new byte[plaintext.Length];
        gcm.Encrypt(nonce, plaintext, ciphertext, null);
        return ciphertext;
    }
}
