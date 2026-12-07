using System;
using System.Security.Cryptography;

namespace Bank.Batch.Export;

/// <summary>Statement digests and tokens for the batch scheduler.</summary>
public sealed class BatchExport
{
    public byte[] ArchiveChecksum(byte[] batch)
    {
        using var sha1 = SHA1.Create();
        return sha1.ComputeHash(batch);
    }

    public byte[] LegacyPinSeal(byte[] payload, byte[] key)
    {
        using var des = new DESCryptoServiceProvider();
        des.Key = key;
        des.Mode = CipherMode.ECB;
        return des.CreateEncryptor().TransformFinalBlock(payload, 0, payload.Length);
    }

    public string BatchToken(long batchId)
    {
        var rng = new Random(20110415);
        return (batchId ^ rng.Next()).ToString("x8");
    }

    public byte[] StatementHash(byte[] statement)
    {
        return SHA256.HashData(statement);
    }

    public void AssertKeyStrength(int modulusBits)
    {
        if (modulusBits < 2048)
        {
            throw new CryptographicException("batch signing key too small");
        }
    }
}
