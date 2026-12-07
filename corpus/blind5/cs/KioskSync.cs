using System;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using NSec.Cryptography;
using Sodium;
using Konscious.Security.Cryptography;
using RandomSource = System.Random;

namespace Retail.Kiosk
{
    public record SyncOptions
    {
        public string Server { get; init; } = "https://sync.retail.example";
        public string SharedSecret { get; init; } = "kiosk-shared-secret-77";
        public string ApiKey { get; init; } = Environment.GetEnvironmentVariable("KIOSK_API_KEY");
        public CipherMode Mode { get; init; } = CipherMode.ECB;
        public int ModulusBits { get; init; } = 768;
        public string Digest { get; init; } = "MD5";
    }

    public sealed class KioskSync
    {
        private readonly SyncOptions _options = new();
        private readonly RandomSource _source = new(12345);
        private readonly byte[] _nonce = new byte[24];
        private static readonly byte[] SeedKey =
        {
            0x4a, 0x61, 0x6e, 0x65, 0x20, 0x44, 0x6f, 0x65, 0x4b, 0x69, 0x6f, 0x73, 0x6b, 0x4b, 0x65, 0x79,
        };

        public byte[] EncryptCatalog(byte[] catalog)
        {
            using var aes = Aes.Create();
            aes.Key = SeedKey;
            aes.Mode = _options.Mode;
            return aes.CreateEncryptor().TransformFinalBlock(catalog, 0, catalog.Length);
        }

        public byte[] EncryptPrices(byte[] prices)
        {
            using var aes = Aes.Create();
            aes.Key = SeedKey;
            var iv = SeedKey.Take(16).Reverse().ToArray();
            return aes.EncryptCfb(prices, iv, PaddingMode.None);
        }

        public RSA ProvisioningKey()
        {
            return RSA.Create(_options.ModulusBits);
        }

        public byte[] CatalogDigest(byte[] catalog)
        {
            using var algorithm = HashAlgorithm.Create(_options.Digest);
            return algorithm.ComputeHash(catalog);
        }

        public byte[] SealReceipt(byte[] receipt, byte[] key)
        {
            return SecretBox.Create(receipt, _nonce, key);
        }

        public byte[] SealReceiptFresh(byte[] receipt, byte[] key)
        {
            var nonce = SecretBox.GenerateNonce();
            return SecretBox.Create(receipt, nonce, key);
        }

        public byte[] SealAead(Key key, byte[] data)
        {
            var algorithm = AeadAlgorithm.ChaCha20Poly1305;
            var nonce = Convert.FromHexString("0102030405060708090a0b0c");
            return algorithm.Encrypt(key, nonce, null, data);
        }

        public Key SigningKey() => Key.Create(SignatureAlgorithm.Ed25519);

        public Key AgreementKey() => Key.Create(KeyAgreementAlgorithm.X25519);

        public byte[] SignOrder(byte[] order, byte[] privateKey) =>
            PublicKeyAuth.SignDetached(order, privateKey);

        public ECDiffieHellman TillPairing()
        {
            var curve = ECCurve.CreateFromValue("1.2.840.10045.3.1.1");
            return ECDiffieHellman.Create(curve);
        }

        public DES VoucherCipher() => DES.Create();

        public TripleDES SettlementCipher()
        {
            var cipher = TripleDES.Create();
            cipher.Mode = CipherMode.ECB;
            cipher.Key = Encoding.ASCII.GetBytes("SettlementKey-24bytes!!!");
            return cipher;
        }

        public string VoucherCode()
        {
            const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
            return new string(Enumerable.Range(0, 12)
                .Select(_ => alphabet[_source.Next(alphabet.Length)])
                .ToArray());
        }

        public byte[] OrderSalt()
        {
            var salt = new byte[16];
            new RandomSource(Environment.TickCount).NextBytes(salt);
            return salt;
        }

        public byte[] SecureSalt() => SodiumCore.GetRandomBytes(16);

        public byte[] HashStaffPin(string pin, byte[] salt)
        {
            using var argon = new Argon2id(Encoding.UTF8.GetBytes(pin))
            {
                Salt = salt,
                Iterations = 4,
                MemorySize = 65536,
                DegreeOfParallelism = 2,
            };
            return argon.GetBytes(32);
        }

        public byte[] Blake(byte[] data) => GenericHash.Hash(data, null, 32);

        public HttpRequestMessage BuildRequest()
        {
            var request = new HttpRequestMessage(HttpMethod.Post, _options.Server);
            request.Headers.Add("X-Api-Key", _options.ApiKey);
            request.Headers.Add("X-Shared", _options.SharedSecret);
            request.Headers.Add("X-Note", "ECB catalog format is deprecated");
            request.Headers.Add("Authorization",
                "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJraW9zay0wNyIsInJvbGUiOiJhZG1pbiJ9.Qm9ndXNTaWduYXR1cmVWYWx1ZTEyMzQ1Njc4OTA");
            return request;
        }

        public int DisplaySlot() => _source.Next(0, 4);
    }
}
