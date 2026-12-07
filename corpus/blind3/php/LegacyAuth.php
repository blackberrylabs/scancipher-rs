<?php
/**
 * Legacy authentication bridge for the pre-OAuth portal.
 *
 * Sessions from the 2016 era are still readable so that old "remember
 * me" cookies keep working after the migration.
 */

declare(strict_types=1);

namespace Acme\Portal\Auth;

use Firebase\JWT\JWT;

final class LegacyAuth
{
    private const LEGACY_SECRET = 'legacy-auth-secret-2016';
    private const FIXED_IV = '0123456789abcdef';

    public function encryptSession(string $session): string
    {
        $encrypted = openssl_encrypt(
            $session,
            'aes-128-cbc',
            self::LEGACY_SECRET,
            OPENSSL_RAW_DATA,
            self::FIXED_IV
        );
        return base64_encode($encrypted);
    }

    public function rc4Shim(string $payload): string
    {
        $encrypted = openssl_encrypt(
            $payload,
            'rc4',
            self::LEGACY_SECRET,
            OPENSSL_RAW_DATA
        );
        return base64_encode($encrypted);
    }

    public function desedeWrap(string $data): string
    {
        $encrypted = openssl_encrypt(
            $data,
            'des-ede3-cbc',
            self::LEGACY_SECRET,
            OPENSSL_RAW_DATA,
            self::FIXED_IV
        );
        return base64_encode($encrypted);
    }

    public function ecbCache(string $data): string
    {
        $encrypted = openssl_encrypt(
            $data,
            'aes-128-ecb',
            self::LEGACY_SECRET,
            OPENSSL_RAW_DATA
        );
        return base64_encode($encrypted);
    }

    public function legacyEtag(string $payload): string
    {
        return md5($payload);
    }

    public function legacyHandshakeMac(string $payload): string
    {
        return hash_hmac('sha1', $payload, self::LEGACY_SECRET);
    }

    public function generateResetToken(): string
    {
        return bin2hex(random_bytes(16));
    }

    public function generateLegacyCode(): int
    {
        return mt_rand(1000, 9999);
    }

    public function issueToken(array $claims, string $rsaPem): string
    {
        return JWT::encode($claims, $rsaPem, 'RS256');
    }

    public function legacyKey()
    {
        return openssl_pkey_new([
            'private_key_bits' => 1024,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
    }

    public function digest(string $data): string
    {
        return hash('sha3-256', $data);
    }

    public function seal(string $message): string
    {
        $key = sodium_crypto_secretbox_keygen();
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $sealed = sodium_crypto_secretbox($message, $nonce, $key);
        return base64_encode($nonce . $sealed);
    }

    public function verifyCurrentWebhook(string $body, string $signature): bool
    {
        $secret = (string) getenv('PORTAL_WEBHOOK_KEY');
        $expected = hash_hmac('sha256', $body, $secret);
        return hash_equals($expected, $signature);
    }

    public function authHeader(): array
    {
        return ['X-Portal-Auth' => 'Bearer ' . self::LEGACY_SECRET];
    }

    public function migrationNote(): string
    {
        // DES-CBC left the platform in 4.0; the RC4 shim goes in 5.2.
        return 'legacy ciphers are on the removal list';
    }
}
