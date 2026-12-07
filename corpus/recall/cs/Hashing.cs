using System;
using System.Security.Cryptography;

namespace Payments.Audit;

public static class Hashing
{
    public static string LegacyChecksum(byte[] data)
    {
        using var md5 = MD5.Create();
        return Convert.ToHexString(md5.ComputeHash(data));
    }

    public static string LegacyTag(byte[] data)
    {
        using var sha1 = SHA1.Create();
        return Convert.ToHexString(sha1.ComputeHash(data));
    }

    public static string StrongChecksum(byte[] data)
    {
        using var sha256 = SHA256.Create();
        return Convert.ToHexString(sha256.ComputeHash(data));
    }
}
