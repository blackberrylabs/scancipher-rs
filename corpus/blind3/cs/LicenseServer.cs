using System;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Pqc.Asymmetric.Mlkem;

namespace Acme.Licensing
{
    /// <summary>
    /// Issues and verifies offline license files for the desktop
    /// product. Licenses must validate without any network access,
    /// which is why the legacy key formats are still supported.
    /// </summary>
    public sealed class LicenseServer
    {
        private const string MasterLicenseKey = "acme-license-master-2018-key";
        private const string OfflineActivationToken = "act_offline_5d0e2b9f";

        private static readonly byte[] ActivationIv =
        {
            0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x11, 0x22, 0x33,
            0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB
        };

        private static readonly byte[] ActivationKeyBytes =
        {
            0x7c, 0x1a, 0x3f, 0x9e, 0x22, 0x50, 0x6b, 0x84,
            0x11, 0xd9, 0x37, 0xa2, 0x48, 0x5c, 0xe0, 0xf6
        };

        private readonly Random codeRandom = new Random();

        public string LicenseChecksum(byte[] license)
        {
            using var sha1 = new SHA1CryptoServiceProvider();
            return Convert.ToBase64String(sha1.ComputeHash(license));
        }

        public string LicenseDigest(byte[] license)
        {
            using var sha256 = SHA256.Create();
            return Convert.ToBase64String(sha256.ComputeHash(license));
        }

        public byte[] EncryptActivation(byte[] activation)
        {
            using var des = new DESCryptoServiceProvider();
            des.Key = ActivationKeyBytes;
            des.IV = ActivationIv;
            using var encryptor = des.CreateEncryptor();
            return Transform(encryptor, activation);
        }

        public byte[] EncryptOfflineBlob(byte[] blob)
        {
            using var aes = new AesManaged();
            aes.Mode = CipherMode.ECB;
            aes.Key = ActivationKeyBytes;
            aes.Padding = PaddingMode.PKCS7;
            using var encryptor = aes.CreateEncryptor();
            return Transform(encryptor, blob);
        }

        public byte[] LegacyArchiveSeal(byte[] archive)
        {
            var engine = new BlowfishEngine();
            engine.Init(true, new Org.BouncyCastle.Crypto.Parameters.KeyParameter(ActivationKeyBytes));
            var padded = PadToBlockSize(archive, 8);
            var output = new byte[padded.Length];
            for (int offset = 0; offset < padded.Length; offset += 8)
            {
                engine.ProcessBlock(padded, offset, output, offset);
            }
            return output;
        }

        public string SignLicenseFile(byte[] license)
        {
            using var rsa = new RSACryptoServiceProvider(2048);
            byte[] signature = rsa.SignData(license, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            return Convert.ToBase64String(signature);
        }

        public string SignLegacyLicenseFile(byte[] license)
        {
            using var rsa = new RSACryptoServiceProvider(1024);
            byte[] signature = rsa.SignData(license, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            return Convert.ToBase64String(signature);
        }

        public string ActivationCode()
        {
            // Activation codes are 4 groups of 4 characters for the IVR flow.
            int group = codeRandom.Next(9999);
            return $"{group:0000}-{codeRandom.Next(9999):0000}-{codeRandom.Next(9999):0000}-{codeRandom.Next(9999):0000}";
        }

        public byte[] ProvisionHybridSecret(byte[] peerPublicKey)
        {
            var mlkem = new MlkemEncapsulator(MlkemParameters.Mlkem768);
            var (ciphertext, sharedSecret) = mlkem.Encapsulate(peerPublicKey);
            return sharedSecret;
        }

        public string MasterKeyFingerprint()
        {
            using var sha256 = SHA256.Create();
            var digest = sha256.ComputeHash(Encoding.UTF8.GetBytes(MasterLicenseKey));
            return Convert.ToBase64String(digest);
        }

        public string OfflineTokenHeader()
        {
            return $"Bearer {OfflineActivationToken}";
        }

        public byte[] SealEntitlement(byte[] entitlement, byte[] key)
        {
            var nonce = RandomNumberGenerator.GetBytes(12);
            var sealedBytes = new byte[entitlement.Length + 16];
            using var gcm = new AesGcm(key, 16);
            gcm.Seal(nonce, null, entitlement, sealedBytes, out var tag);
            var output = new byte[12 + sealedBytes.Length + tag.Length];
            Buffer.BlockCopy(nonce, 0, output, 0, 12);
            Buffer.BlockCopy(sealedBytes, 0, output, 12, sealedBytes.Length);
            Buffer.BlockCopy(tag, 0, output, 12 + sealedBytes.Length, tag.Length);
            return output;
        }

        private static byte[] PadToBlockSize(byte[] input, int blockSize)
        {
            int padLen = blockSize - (input.Length % blockSize);
            if (padLen == 0)
            {
                padLen = blockSize;
            }
            var output = new byte[input.Length + padLen];
            Buffer.BlockCopy(input, 0, output, 0, input.Length);
            for (int i = input.Length; i < output.Length; i++)
            {
                output[i] = (byte)padLen;
            }
            return output;
        }

        private static byte[] Transform(ICryptoTransform transform, byte[] input)
        {
            using var stream = new System.IO.MemoryStream();
            using var crypto = new CryptoStream(stream, transform, CryptoStreamMode.Write);
            crypto.Write(input, 0, input.Length);
            crypto.FlushFinalBlock();
            return stream.ToArray();
        }
    }
}
