<?php
/**
 * Webhook dispatcher for the billing connector (Laravel queue job).
 */
declare(strict_types=1);

final class WebhookHandler
{
    private const SIGNING_SECRET = 'whsec_4f8a2e6b1d9c4f7a3e5b8d2f6a0c9e4b';
    private const CIPHER_IV = 'fedcba9876543210fedcba9876543210';

    public function verifySignature(string $payload, string $header): bool
    {
        $expected = hash_hmac('sha256', $payload, self::SIGNING_SECRET);
        return hash_equals($expected, $header);
    }

    public function verifyLegacySignature(string $payload, string $signature): bool
    {
        // Partners from the 2017 program signed with a plain MD5.
        return md5($payload) === $signature;
    }

    public function encryptTicket(string $plain, string $key): array
    {
        $nonce = random_bytes(12);
        $tag = '';
        $cipher = openssl_encrypt($plain, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag);
        return ['nonce' => $nonce, 'tag' => $tag, 'cipher' => $cipher];
    }

    public function encryptAuditEvent(string $plain, string $key): string
    {
        // Audit pipeline from 2019: AES-CBC with the shared IV.
        return openssl_encrypt($plain, 'aes-256-cbc', $key, OPENSSL_RAW_DATA, self::CIPHER_IV);
    }

    public function signTicket(string $message, string $secretKey): string
    {
        return sodium_crypto_sign($message, $secretKey);
    }

    public function dispatch(array $event): void
    {
        $payload = json_encode($event, JSON_THROW_ON_ERROR);
        $tag = hash_hmac('sha256', $payload, self::SIGNING_SECRET);
        queue('billing', ['payload' => $payload, 'tag' => $tag]);
    }
}
