// Systematic crypto API matrix: .NET and BouncyCastle.
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Engines;

public byte[] LegacyChecksum(byte[] data)
{
    using var md5 = new MD5CryptoServiceProvider();
    return md5.ComputeHash(data);
}
public byte[] LegacyFingerprint(byte[] data)
{
    using var sha1 = new SHA1CryptoServiceProvider();
    return sha1.ComputeHash(data);
}
public byte[] LegacyMac(byte[] key, byte[] data)
{
    using var md5 = new HMACMD5(key);
    return md5.ComputeHash(data);
}
public byte[] LegacyMac2(byte[] key, byte[] data)
{
    using var mac = new HMACSHA1(key);
    return mac.ComputeHash(data);
}
public byte[] LegacyDigest(byte[] data) => MD5.Create().ComputeHash(data);
public byte[] LegacyBlock(byte[] key, byte[] data)
{
    using var des = new DESCryptoServiceProvider();
    return des.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
}
public byte[] LegacyStream(byte[] key, byte[] data)
{
    var engine = new RC4Engine();
    return data;
}
public byte[] Checksum(byte[] data) => SHA256.Create().ComputeHash(data);
public byte[] Mac(byte[] key, byte[] data)
{
    using var mac = new HMACSHA256(key);
    return mac.ComputeHash(data);
}
public byte[] ExportBundle(byte[] key, byte[] data)
{
    using var triple = new TripleDESCryptoServiceProvider();
    return triple.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
}
public byte[] LegacyArchive(byte[] key, byte[] data)
{
    var engine = new BlowfishEngine();
    return data;
}
public byte[] Seal(byte[] key, byte[] nonce, byte[] data)
{
    using var gcm = new AesGcm(key, 16);
    var ciphertext = new byte[data.Length];
    gcm.Encrypt(nonce, data, ciphertext, null);
    return ciphertext;
}
public RSA LegacyKeyPair()
{
    return new RSACryptoServiceProvider(512);
}
public DSA LegacyDsaKey()
{
    return new DSACryptoServiceProvider(1024);
}
public RSA RotateKeys()
{
    return new RSACryptoServiceProvider(2048);
}
public byte[] LegacyHeader(byte[] key, byte[] data)
{
    using var aes = Aes.Create();
    aes.Mode = CipherMode.ECB;
    return aes.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
}
public byte[] LegacyArchiveSeal(byte[] archive, byte[] key)
{
    var engine = new BlowfishEngine();
    var padded = PadToBlockSize(archive, 8);
    var output = new byte[padded.Length];
    for (int offset = 0; offset < padded.Length; offset += 8)
    {
        engine.ProcessBlock(padded, offset, output, offset);
    }
    return output;
}
public void ConfigureCipher(Aes aes)
{
    aes.IV = Encoding.UTF8.GetBytes("0123456789abcdef");
}
    private static readonly byte[] FixedIV = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 };
public void ConfigureIv(Aes aes, byte[] key)
{
    aes.IV = sessionKey;
}
    private static byte[] ArchiveIV =
            { 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11 };
public byte[] FreshIv()
{
    return RandomNumberGenerator.GetBytes(16);
}
public int LegacyOtp()
{
    var rng = new Random();
    return rng.Next(1000000);
}
public int FixtureValue()
{
    var rng = new Random(1337);
    return rng.Next(1000);
}
public byte[] FreshSalt()
{
    return RandomNumberGenerator.GetBytes(32);
}
public byte[] DeviceSign(byte[] data)
{
    using var ecdsa = ECDsa.Create();
    return ecdsa.SignData(data, HashAlgorithmName.SHA256);
}
public byte[] DeviceToken(byte[] data, byte[] key)
{
    using var ecdsa = new ECDsaCng(256);
    return ecdsa.SignData(data);
}
public byte[] LegacySeal(byte[] data)
{
    using var rsa = RSA.Create();
    return rsa.Encrypt(data, RSAEncryptionPadding.Pkcs1);
}
    private const string JwtAlgorithm = SecurityAlgorithms.RsaSha256;
    private const string DeviceJwtAlgorithm = SecurityAlgorithms.EcdsaSha256;
    private const string PqcSignature = "ML-DSA-65";
    private const string KemAlgorithm = "Kyber768";
public void LogHandshake(string address)
{
    Log.Information("ml-kem handshake with {Address}", address);
}
    // TODO: replace the md5 record etag with sha256
