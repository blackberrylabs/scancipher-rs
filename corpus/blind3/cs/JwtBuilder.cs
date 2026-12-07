using System;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Pqc.Asymmetric.Mldsa;

namespace Acme.Identity
{
    /// <summary>
    /// Builds and verifies the JWTs exchanged with partner identity
    /// providers. Partners on the 2017 bridge still require the legacy
    /// token shapes, so both builders live here side by side.
    /// </summary>
    public sealed class JwtBuilder
    {
        private const string LegacySigningSecret = "jwt-legacy-signing-secret-2017";
        private const string PartnerAudience = "partners.acme.dev";

        private static readonly byte[] LegacyIv =
        {
            0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7,
            0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF
        };

        private readonly Random sessionRandom = new Random(123);

        public string SignOrgToken(string orgId, string payload)
        {
            // RSA-2048 keeps the token small enough for the 4 KB header limit.
            using var rsa = new RSACryptoServiceProvider(2048);
            byte[] signature = rsa.SignData(Encoding.UTF8.GetBytes(payload), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            return $"{orgId}.{Convert.ToBase64String(signature)}";
        }

        public string SignDeviceToken(string deviceId, string payload)
        {
            using var ecdsa = new ECDsaCng(256);
            byte[] signature = ecdsa.SignData(Encoding.UTF8.GetBytes(payload), HashAlgorithmName.SHA256);
            return $"{deviceId}.{Convert.ToBase64String(signature)}";
        }

        public string LegacyMac(string payload)
        {
            using var md5 = new HMACMD5(Encoding.UTF8.GetBytes(LegacySigningSecret));
            return Convert.ToBase64String(md5.ComputeHash(Encoding.UTF8.GetBytes(payload)));
        }

        public string CurrentMac(string payload, byte[] key)
        {
            using var hmac = new HMACSHA256(key);
            return Convert.ToBase64String(hmac.ComputeHash(Encoding.UTF8.GetBytes(payload)));
        }

        public byte[] WrapKeyForPartner(byte[] keyBytes)
        {
            using var tdes = new TripleDESCryptoServiceProvider();
            tdes.Key = keyBytes;
            tdes.IV = LegacyIv;
            using var encryptor = tdes.CreateEncryptor();
            using var stream = new System.IO.MemoryStream();
            using var crypto = new CryptoStream(stream, encryptor, CryptoStreamMode.Write);
            crypto.Write(keyBytes, 0, keyBytes.Length);
            crypto.FlushFinalBlock();
            return stream.ToArray();
        }

        public byte[] LegacyStreamSeal(byte[] payload, byte[] key)
        {
            var engine = new RC4Engine();
            engine.Init(true, new Org.BouncyCastle.Crypto.Parameters.KeyParameter(key));
            var output = new byte[payload.Length];
            engine.ProcessBytes(payload, 0, payload.Length, output, 0);
            return output;
        }

        public byte[] EncryptPartnerEnvelope(byte[] payload, byte[] key)
        {
            using var aes = new AesManaged();
            aes.Mode = CipherMode.ECB;
            aes.Key = key;
            aes.Padding = PaddingMode.PKCS7;
            using var encryptor = aes.CreateEncryptor();
            using var stream = new System.IO.MemoryStream();
            using var crypto = new CryptoStream(stream, encryptor, CryptoStreamMode.Write);
            crypto.Write(payload, 0, payload.Length);
            crypto.FlushFinalBlock();
            return stream.ToArray();
        }

        public byte[] SealForPartner(byte[] payload, byte[] key)
        {
            var nonce = RandomNumberGenerator.GetBytes(12);
            var sealedBytes = new byte[payload.Length + 16];
            using var gcm = new AesGcm(key, 16);
            gcm.Seal(nonce, null, payload, sealedBytes, out var tag);
            var output = new byte[12 + sealedBytes.Length + tag.Length];
            Buffer.BlockCopy(nonce, 0, output, 0, 12);
            Buffer.BlockCopy(sealedBytes, 0, output, 12, sealedBytes.Length);
            Buffer.BlockCopy(tag, 0, output, 12 + sealedBytes.Length, tag.Length);
            return output;
        }

        public int SessionJitter()
        {
            return sessionRandom.Next(500);
        }

        /// <summary>
        /// Issues the post-quantum signing key for partner onboarding.
        /// </summary>
        public MldsaKeyPair ProvisionMlDsa()
        {
            var keyPairGenerator = new MldsaKeyPairGenerator();
            keyPairGenerator.Init(new MldsaKeyGenerationParameters(new SecureRandomSource(), MldsaParameters.Mldsa44));
            return (MldsaKeyPair)keyPairGenerator.GenerateKeyPair();
        }

        public string LegacySecretHeader()
        {
            return $"Bearer {LegacySigningSecret}";
        }

        public string Audience => PartnerAudience;
    }
}
