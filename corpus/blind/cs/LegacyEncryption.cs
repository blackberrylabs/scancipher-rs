using System.Security.Cryptography;

namespace Payments.Archive;

/// <summary>
/// Reads the blobs written by the 2014-2019 archive service. Deleted
/// once the warehouse migration completes.
/// </summary>
public static class LegacyEncryption
{
    private static readonly byte[] ArchiveIV =
        { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x22, 0x33, 0x44 };
    private const string ArchiveKey = "Kf9mQ2xv7Rp4Lz8Wn3Tc6Bd1Ye5Uh0Sa";

    public static byte[] LegacyChecksum(byte[] data)
    {
        using var md5 = MD5.Create();
        return md5.ComputeHash(data);
    }

    public static byte[] LegacySha1(byte[] data)
    {
        using var sha1 = SHA1.Create();
        return sha1.ComputeHash(data);
    }

    public static byte[] Checksum(byte[] data)
    {
        using var sha256 = SHA256.Create();
        return sha256.ComputeHash(data);
    }

    public static byte[] DecryptArchiveBlob(byte[] blob)
    {
        using var des = DES.Create();
        des.IV = ArchiveIV;
        des.Key = System.Text.Encoding.ASCII.GetBytes(ArchiveKey.Substring(0, 8));
        using var decryptor = des.CreateDecryptor();
        return decryptor.TransformFinalBlock(blob, 0, blob.Length);
    }

    public static byte[] DecryptSettlementBlob(byte[] blob)
    {
        using var triple = TripleDES.Create();
        triple.IV = ArchiveIV;
        triple.Key = System.Text.Encoding.ASCII.GetBytes(ArchiveKey);
        using var decryptor = triple.CreateDecryptor();
        return decryptor.TransformFinalBlock(blob, 0, blob.Length);
    }

    public static byte[] DecryptLegacyAesBlob(byte[] blob)
    {
        using var aes = Aes.Create();
        aes.Mode = CipherMode.ECB;
        aes.Key = System.Text.Encoding.ASCII.GetBytes(ArchiveKey);
        using var decryptor = aes.CreateDecryptor();
        return decryptor.TransformFinalBlock(blob, 0, blob.Length);
    }
}
