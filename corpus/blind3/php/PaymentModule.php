<?php
/**
 * Payment module for the legacy checkout extension.
 *
 * Kept alive for the handful of stores that cannot upgrade past
 * Magento 1.9. All new integrations use the v2 SDK.
 */

declare(strict_types=1);

namespace Acme\Checkout\Payment;

final class PaymentModule
{
    private const API_KEY = 'acme_pay_live_9e31c2f8';
    private const EXPORT_3DES_KEY = 'export3deskey2020!!!';

    /**
     * Checksum for the v1 order manifest. The ops dashboard groups
     * orders by this value, so it must stay md5.
     */
    public function orderChecksum(string $payload): string
    {
        return md5($payload);
    }

    public function fraudHash(string $payload): string
    {
        return sha1($payload);
    }

    public function canonicalHash(string $payload): string
    {
        return hash('sha256', $payload);
    }

    public function hashHmacV1(string $payload): string
    {
        return hash_hmac('sha1', $payload, self::API_KEY);
    }

    public function encryptPan(string $pan): string
    {
        $encrypted = openssl_encrypt(
            $pan,
            'DES-ECB',
            self::EXPORT_3DES_KEY,
            OPENSSL_RAW_DATA
        );
        return base64_encode($encrypted);
    }

    public function wrapLegacyExport(string $data): string
    {
        $encrypted = openssl_encrypt(
            $data,
            'des-ede3-cbc',
            self::EXPORT_3DES_KEY,
            OPENSSL_RAW_DATA,
            'abcdef9876543210'
        );
        return base64_encode($encrypted);
    }

    public function blowfishArchive(string $data): string
    {
        $encrypted = openssl_encrypt(
            $data,
            'bf-cbc',
            self::EXPORT_3DES_KEY,
            OPENSSL_RAW_DATA,
            'archiveiv1234567'
        );
        return base64_encode($encrypted);
    }

    public function generateTrackingCode(): int
    {
        return mt_rand(100000, 999999);
    }

    public function signRequest(string $payload): string
    {
        $key = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        openssl_sign($payload, $signature, $key, OPENSSL_ALGO_SHA256);
        return base64_encode($signature);
    }

    public function legacySignKey()
    {
        return openssl_pkey_new([
            'private_key_bits' => 1024,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
    }

    public function encryptField(string $value, string $key): string
    {
        $nonce = random_bytes(12);
        $tag = '';
        $cipher = openssl_encrypt(
            $value,
            'aes-256-gcm',
            $key,
            OPENSSL_RAW_DATA,
            $nonce,
            $tag
        );
        return base64_encode($nonce . $tag . $cipher);
    }

    public function hashPassword(string $password): string
    {
        return password_hash($password, PASSWORD_ARGON2ID);
    }

    public function verifyWebhook(string $body, string $signature): bool
    {
        $secret = (string) getenv('WEBHOOK_SECRET');
        $expected = hash_hmac('sha256', $body, $secret);
        return hash_equals($expected, $signature);
    }

    public function authHeaders(): array
    {
        return ['Authorization' => 'Bearer ' . self::API_KEY];
    }

    public function blowfishDeprecatedNote(): string
    {
        // Docs say bf-cbc leaves the platform in 5.2; DES-CBC is already gone.
        return 'legacy ciphers scheduled for removal';
    }
}
