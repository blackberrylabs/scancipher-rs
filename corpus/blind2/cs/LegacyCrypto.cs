using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Engines;

namespace Acme.Payments.Legacy;

public static class LegacyCrypto
{
    private static readonly byte[] FixedIv =
    {
        0x0a, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f, 0x70, 0x81,
        0x92, 0xa3, 0xb4, 0xc5, 0xd6, 0xe7, 0xf8, 0x09
    };

    public static byte[] DecryptTripleDes(byte[] blob, byte[] key)
    {
        using var tdes = new TripleDESCryptoServiceProvider();
        tdes.IV = FixedIv;
        using var decryptor = tdes.CreateDecryptor(key, tdes.IV);
        return decryptor.TransformFinalBlock(blob, 0, blob.Length);
    }
    public static byte[] DecryptLegacyDes(byte[] blob, byte[] key)
    {
        using var des = new DESCryptoServiceProvider();
        using var decryptor = des.CreateDecryptor(key, des.IV);
        return decryptor.TransformFinalBlock(blob, 0, blob.Length);
    }

    public static byte[] DecryptAesEcb(byte[] blob, byte[] key)
    {
        using var aes = Aes.Create();
        aes.Mode = CipherMode.ECB;
        using var decryptor = aes.CreateDecryptor(key, aes.IV);
        return decryptor.TransformFinalBlock(blob, 0, blob.Length);
    }

    public static byte[] Rc4Crypt(byte[] key, byte[] data)
    {
        byte[] s = new byte[256];
        int j = 0;
        for (int i = 0; i < 256; i++)
        {
            s[i] = (byte)i;
            j = (j + s[i] + key[i % key.Length]) & 255;
            (s[i], s[j]) = (s[j], s[i]);
        }
        byte[] outBytes = new byte[data.Length];
        int x = 0, y = 0;
        for (int k = 0; k < data.Length; k++)
        {
            x = (x + 1) & 255;
            y = (y + s[x]) & 255;
            (s[x], s[y]) = (s[y], s[x]);
            outBytes[k] = (byte)(data[k] ^ s[(s[x] + s[y]) & 255]);
        }
        return outBytes;
    }

    public static byte[] DecryptBlowfish(byte[] blob, byte[] key)
    {
        var blowfish = new BlowfishEngine();
        byte[] outBytes = new byte[blob.Length];
        blowfish.Init(true, new Org.BouncyCastle.Crypto.Parameters.KeyParameter(key));
        blowfish.ProcessBlock(blob, 0, outBytes, 0);
        return outBytes;
    }

    public static byte[] SealModern(byte[] payload, byte[] key)
    {
        byte[] nonce = new byte[12];
        RandomNumberGenerator.Fill(nonce);
        using var gcm = new AesGcm(key, 16);
        return gcm.Encrypt(nonce, payload, null);
    }

    public static byte[] DeriveKey(string password, byte[] salt)
    {
        using var pbkdf2 = new Rfc2898DeriveBytes(password, salt, 210_000, HashAlgorithmName.SHA256);
        return pbkdf2.GetBytes(32);
    }
}