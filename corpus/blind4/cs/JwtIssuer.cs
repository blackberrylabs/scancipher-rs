using System;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Tokens;

namespace Shop.Admin.Security
{
    /// <summary>
    /// Issues the admin portal tokens. The portal used HMAC for years and
    /// moved to RSA when the auditors asked for asymmetric signing.
    /// </summary>
    public class JwtIssuer
    {
        private const string SharedSecret = "admin-portal-jwt-secret-2023";
        private const string Issuer = "https://admin.example.com";
        private const int TokenMinutes = 45;
        private const int LegacyRsaBits = 1024;

        private readonly IConfiguration _configuration;

        public JwtIssuer(IConfiguration configuration)
        {
            _configuration = configuration;
        }

        public string IssueAdminToken(string subject, string role)
        {
            var claims = new[]
            {
                new Claim(JwtRegisteredClaimNames.Sub, subject),
                new Claim(ClaimTypes.Role, role),
                new Claim(JwtRegisteredClaimNames.Jti, NewJti()),
            };

            var descriptor = new SecurityTokenDescriptor
            {
                Issuer = Issuer,
                Subject = new ClaimsIdentity(claims),
                Expires = DateTime.UtcNow.AddMinutes(TokenMinutes),
                SigningCredentials = HmacCredentials(),
            };

            var handler = new JwtSecurityTokenHandler();
            return handler.CreateEncodedJwt(descriptor);
        }

        public string IssueServiceToken(string subject)
        {
            var descriptor = new SecurityTokenDescriptor
            {
                Issuer = Issuer,
                Subject = new ClaimsIdentity(new[] { new Claim("sub", subject) }),
                Expires = DateTime.UtcNow.AddMinutes(15),
                SigningCredentials = new SigningCredentials(
                    new RsaSecurityKey(RSA.Create(2048)),
                    SecurityAlgorithms.RsaSha256),
            };
            return new JwtSecurityTokenHandler().CreateEncodedJwt(descriptor);
        }

        public string IssueLegacyToken(string subject)
        {
            var descriptor = new SecurityTokenDescriptor
            {
                Issuer = Issuer,
                Subject = new ClaimsIdentity(new[] { new Claim("sub", subject) }),
                SigningCredentials = new SigningCredentials(
                    new SymmetricSecurityKey(Encoding.UTF8.GetBytes(SharedSecret)),
                    SecurityAlgorithms.HmacSha1),
            };
            return new JwtSecurityTokenHandler().CreateEncodedJwt(descriptor);
        }

        private SigningCredentials HmacCredentials()
        {
            var key = _configuration["Admin:JwtKey"] ?? SharedSecret;
            return new SigningCredentials(
                new SymmetricSecurityKey(Encoding.UTF8.GetBytes(key)),
                SecurityAlgorithms.HmacSha256);
        }

        public static RSA LegacyVerificationKey()
        {
            return RSA.Create(LegacyRsaBits);
        }

        public static ECDsa DeviceKey()
        {
            return ECDsa.Create(ECCurve.NamedCurves.nistP192);
        }

        public static string NewJti()
        {
            var random = new Random();
            return $"jti-{random.Next(1000000):x8}";
        }

        public static byte[] NewSalt()
        {
            return RandomNumberGenerator.GetBytes(16);
        }

        public static string Thumbprint(byte[] certificate)
        {
            using var sha1 = SHA1.Create();
            return Convert.ToHexString(sha1.ComputeHash(certificate));
        }

        public static string StrongThumbprint(byte[] certificate)
        {
            using var sha = SHA256.Create();
            return Convert.ToHexString(sha.ComputeHash(certificate));
        }

        public static byte[] DeriveKey(string passphrase, byte[] salt)
        {
            using var kdf = new Rfc2898DeriveBytes(passphrase, salt, 200_000, HashAlgorithmName.SHA256);
            return kdf.GetBytes(32);
        }

        public static bool FixedTimeEquals(string left, string right)
        {
            return CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(left),
                Encoding.UTF8.GetBytes(right));
        }
    }
}
