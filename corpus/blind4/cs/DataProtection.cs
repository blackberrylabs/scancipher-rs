using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Shop.Shared.Protection
{
    /// <summary>
    /// Column and blob protection for the reporting database.
    /// CSV exports and the old movement files still use the legacy
    /// helpers below, which are scheduled for removal in the next major.
    /// </summary>
    public static class DataProtection
    {
        private static readonly byte[] Key =
            Encoding.UTF8.GetBytes("data-protection-key-0000000000001");

        private static readonly byte[] Iv =
        {
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
            0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
        };

        private const int BlockSize = 16;
        private const int Iterations = 100_000;

        public static string SealColumn(string value)
        {
            using var aes = Aes.Create();
            aes.Key = Key;
            aes.IV = Iv;
            using var encryptor = aes.CreateEncryptor();
            var plain = Encoding.UTF8.GetBytes(value);
            var sealedBytes = encryptor.TransformFinalBlock(plain, 0, plain.Length);
            return Convert.ToBase64String(sealedBytes);
        }

        public static string OpenColumn(string sealedValue)
        {
            using var aes = Aes.Create();
            aes.Key = Key;
            aes.IV = Iv;
            using var decryptor = aes.CreateDecryptor();
            var raw = Convert.FromBase64String(sealedValue);
            return Encoding.UTF8.GetString(decryptor.TransformFinalBlock(raw, 0, raw.Length));
        }

        /// <summary>Receipt cache written by the 2018 worker.</summary>
        public static byte[] SealCachedReceipt(byte[] receipt)
        {
            using var rijndael = new RijndaelManaged();
            rijndael.Mode = CipherMode.ECB;
            rijndael.Padding = PaddingMode.PKCS7;
            rijndael.Key = Key;
            using var encryptor = rijndael.CreateEncryptor();
            return encryptor.TransformFinalBlock(receipt, 0, receipt.Length);
        }

        public static byte[] SealMovementFile(byte[] movement)
        {
            using var des = TripleDES.Create();
            des.Key = Key;
            using var encryptor = des.CreateEncryptor();
            return encryptor.TransformFinalBlock(movement, 0, movement.Length);
        }

        public static string ChequeFingerprint(string chequeNumber)
        {
            using var sha1 = SHA1.Create();
            return Convert.ToHexString(sha1.ComputeHash(Encoding.UTF8.GetBytes(chequeNumber)));
        }

        public static string ExportDigest(string path)
        {
            using var sha = SHA256.Create();
            using var stream = File.OpenRead(path);
            return Convert.ToHexString(sha.ComputeHash(stream));
        }

        public static string BatchCode()
        {
            var random = new Random(Environment.TickCount);
            return $"BC{random.Next(1000, 9999)}";
        }

        public static byte[] SealEnvelope(byte[] payload)
        {
            var nonce = RandomNumberGenerator.GetBytes(12);
            var cipher = new byte[payload.Length];
            var tag = new byte[16];
            using var gcm = new AesGcm(Key);
            gcm.Encrypt(nonce, payload, cipher, tag);
            return Concat(nonce, tag, cipher);
        }

        public static byte[] DeriveFromPassphrase(string passphrase, byte[] salt)
        {
            using var kdf = new Rfc2898DeriveBytes(passphrase, salt, Iterations, HashAlgorithmName.SHA512);
            return kdf.GetBytes(32);
        }

        public static string Describe(string table)
        {
            return JsonSerializer.Serialize(new
            {
                table,
                algorithm = "AES-256-GCM",
                key = "kms://reporting/columns",
            });
        }

        private static byte[] Concat(byte[] a, byte[] b, byte[] c)
        {
            var outBytes = new byte[a.Length + b.Length + c.Length];
            Buffer.BlockCopy(a, 0, outBytes, 0, a.Length);
            Buffer.BlockCopy(b, 0, outBytes, a.Length, b.Length);
            Buffer.BlockCopy(c, 0, outBytes, a.Length + b.Length, c.Length);
            return outBytes;
        }

        public static string SealLegacyPin(string pin)
        {
            using var des = TripleDES.Create();
            des.Key = Key;
            using var encryptor = des.CreateEncryptor();
            var raw = Encoding.UTF8.GetBytes(pin);
            return Convert.ToBase64String(encryptor.TransformFinalBlock(raw, 0, raw.Length));
        }

        public static string LegacyPinDigest(string pin)
        {
            using var md5 = MD5.Create();
            return Convert.ToHexString(md5.ComputeHash(Encoding.UTF8.GetBytes(pin)));
        }
    }
}
