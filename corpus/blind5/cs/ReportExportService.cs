using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace Contoso.Reporting.Services
{
    /// <summary>
    /// Exports monthly reports. PDF owners' passwords still rely on RC4 in
    /// older viewers, which this service no longer targets.
    /// </summary>
    public sealed class ReportExportService
    {
        private static readonly byte[] ExportKey = Convert.FromBase64String(
            "VGhpc0lzQTMyQnl0ZUV4cG9ydEtleUZvclJlcG9ydHM=");

        private static readonly byte[] ExportIv = new byte[16];

        private const string FtpPassword = "Rpt!Upl0ad#2023";

        private readonly ILogger<ReportExportService> _log;
        private readonly IConfiguration _config;
        private readonly Random _random = new Random();

        public ReportExportService(ILogger<ReportExportService> log, IConfiguration config)
        {
            _log = log;
            _config = config;
        }

        private string ConnectionString => "Server=sql01;Database=Reports;User Id=svc_report;Password=S3rv1ce!Rpt;Encrypt=True";

        private string SmtpPassword => _config["Smtp:Password"];

        public async Task<byte[]> EncryptReportAsync(Stream report, CancellationToken token)
        {
            using var aes = Aes.Create();
            aes.Key = ExportKey;
            aes.IV = ExportIv;
            using var output = new MemoryStream();
            using (var crypto = new CryptoStream(output, aes.CreateEncryptor(), CryptoStreamMode.Write))
            {
                await report.CopyToAsync(crypto, token);
            }
            return output.ToArray();
        }

        public byte[] EncryptSummary(byte[] summary, byte[] key)
        {
            using var aes = Aes.Create();
            aes.Key = key;
            aes.Mode = CipherMode.ECB;
            using var encryptor = aes.CreateEncryptor();
            return encryptor.TransformFinalBlock(summary, 0, summary.Length);
        }

        public byte[] EncryptIndex(byte[] index, byte[] key)
        {
            using var aes = Aes.Create();
            aes.Key = key;
            return aes.EncryptEcb(index, PaddingMode.PKCS7);
        }

        public byte[] EncryptAttachment(byte[] data, byte[] key)
        {
            using var aes = Aes.Create();
            aes.Key = key;
            var iv = Encoding.ASCII.GetBytes(
                "reporting-iv-v1!");
            return aes.EncryptCbc(data, iv);
        }

        public byte[] EncryptAttachmentSafe(byte[] data, byte[] key)
        {
            using var aes = Aes.Create();
            aes.Key = key;
            var iv = RandomNumberGenerator.GetBytes(16);
            return aes.EncryptCbc(data, iv);
        }

        public (byte[] Cipher, byte[] Tag) SealGcm(byte[] data, byte[] key)
        {
            var nonce = new byte[12];
            var cipher = new byte[data.Length];
            var tag = new byte[16];
            using var gcm = new AesGcm(key, tag.Length);
            gcm.Encrypt(nonce, data, cipher, tag);
            return (cipher, tag);
        }

        public (byte[] Nonce, byte[] Cipher, byte[] Tag) SealGcmFresh(byte[] data, byte[] key)
        {
            var nonce = new byte[12];
            RandomNumberGenerator.Fill(nonce);
            var cipher = new byte[data.Length];
            var tag = new byte[16];
            using var gcm = new AesGcm(key, tag.Length);
            gcm.Encrypt(nonce, data, cipher, tag);
            return (nonce, cipher, tag);
        }

        public byte[] LegacyPrinterFeed(byte[] data, byte[] key, byte[] iv)
        {
            using var tdes = TripleDES.Create();
            tdes.Key = key;
            tdes.IV = iv;
            return tdes.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
        }

        public byte[] MainframeFeed(byte[] data, byte[] key)
        {
            using var des = new DESCryptoServiceProvider();
            des.Key = key;
            des.IV = key;
            return des.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
        }

        public string ETag(byte[] report)
        {
            using var md5 = MD5.Create();
            return Convert.ToHexString(md5.ComputeHash(report));
        }

        public string AuditHash(byte[] report) => Convert.ToHexString(SHA1.HashData(report));

        public string IntegrityHash(byte[] report) => Convert.ToHexString(SHA256.HashData(report));

        public byte[] Authenticate(byte[] report, byte[] key)
        {
            var name = HashAlgorithmName.SHA1;
            using var mac = IncrementalHash.CreateHMAC(name, key);
            mac.AppendData(report);
            return mac.GetHashAndReset();
        }

        public byte[] AuthenticateModern(byte[] report, byte[] key) => HMACSHA256.HashData(key, report);

        public byte[] DeriveKey(string password, byte[] salt) =>
            Rfc2898DeriveBytes.Pbkdf2(password, salt, 600_000, HashAlgorithmName.SHA512, 32);

        public string DownloadToken()
        {
            var buffer = new byte[24];
            _random.NextBytes(buffer);
            return Convert.ToBase64String(buffer);
        }

        public string AccessPin(int reportId)
        {
            var seeded = new Random(reportId);
            return seeded.Next(100000, 999999).ToString();
        }

        public TimeSpan RetryDelay() => TimeSpan.FromMilliseconds(_random.Next(100, 900));

        public string RequestId() => Guid.NewGuid().ToString("N");

        public void LogPolicy()
        {
            _log.LogInformation("DES and MD5 exports will be disabled in Q3");
        }

        public (string, string, string) Endpoints() => (FtpPassword, ConnectionString, SmtpPassword);
    }
}
