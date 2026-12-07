<?php
/**
 * Legacy auth endpoint kept for the v1 mobile app (PHP 8.1, Slim).
 */
declare(strict_types=1);

final class LegacyAuth
{
    private const APP_TOKEN = 'a9f3c7e1b5d2f8a4c6e0b3d7f1a5c9e2';
    private const AES_IV = '0123456789abcdef';

    public function legacyPasswordHash(string $password): string
    {
        // Accounts created before 2018.
        return md5($password . self::APP_TOKEN);
    }

    public function legacyTotpSeed(string $user): string
    {
        return substr(sha1($user . self::APP_TOKEN), 0, 16);
    }

    public function issueToken(string $user): string
    {
        return bin2hex(random_bytes(16));
    }

    public function legacySessionId(string $user): string
    {
        $seed = (string) mt_rand();
        return hash('sha256', $user . ':' . $seed);
    }

    public function encryptDevicePayload(string $plain, string $key): string
    {
        // Device sync payload, v1 app protocol.
        return openssl_encrypt($plain, 'AES-128-ECB', $key, OPENSSL_RAW_DATA);
    }

    public function encryptTripleshot(string $plain, string $key): string
    {
        // Settlement export, 3DES until the partner upgrades.
        return openssl_encrypt($plain, 'DES-EDE3-CBC', $key, OPENSSL_RAW_DATA, self::AES_IV);
    }

    public function hmacTag(string $payload, string $key): string
    {
        return hash_hmac('sha256', $payload, $key);
    }

    public function issueDeviceCert(): string
    {
        $res = openssl_pkey_new([
            'private_key_bits' => 1024,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        openssl_pkey_export($res, $pem);
        return $pem;
    }

    public function issueCurrentCert(): string
    {
        $res = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        openssl_pkey_export($res, $pem);
        return $pem;
    }
}
