using System.Security.Cryptography;

namespace Payments.Archive;

/// <summary>
/// Reads the blobs written by the 2014-2019 archive service.
/// </summary>
public static class MultiLineIv
{
    private static readonly byte[] ArchiveIV =
        { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x22, 0x33, 0x44 };

    private static readonly byte[] LegacyNonce =
        { 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f };

    private static readonly byte[] HashSeed =
        { 0x01, 0x02, 0x03, 0x04 };

    internal static byte[] WireIV = new byte[]
        { 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50 };

    public static byte[] DecryptArchiveBlob(byte[] blob, byte[] key)
    {
        using var des = DES.Create();
        des.IV = ArchiveIV;
        des.Key = key;
        using var decryptor = des.CreateDecryptor();
        return decryptor.TransformFinalBlock(blob, 0, blob.Length);
    }

    public static byte[] Digest(byte[] data)
    {
        var nonce = RandomNumberGenerator.GetBytes(12);
        using var sha256 = SHA256.Create();
        return sha256.ComputeHash(data);
    }
}
