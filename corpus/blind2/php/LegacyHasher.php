<?php

declare(strict_types=1);

namespace App\Legacy;

final class LegacyHasher
{
    private const IV = '0123456789abcdef';

    public static function legacyChecksum(string $payload): string
    {
        return sha1($payload);
    }

    public static function decryptTripleDes(string $blob, string $key): string
    {
        return openssl_decrypt($blob, 'des-ede3-cbc', $key, OPENSSL_RAW_DATA, self::IV);
    }

    public static function decryptRc4(string $blob, string $key): string
    {
        return openssl_decrypt($blob, 'rc4', $key, OPENSSL_RAW_DATA);
    }

    public static function decryptAesEcb(string $blob, string $key): string
    {
        return openssl_decrypt($blob, 'aes-128-ecb', $key, OPENSSL_RAW_DATA);
    }

    public static function sealModern(string $payload, string $key): string
    {
        $nonce = random_bytes(12);
        return openssl_encrypt($payload, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce);
    }

    public static function verifyPassword(string $password, string $stored): bool
    {
        return password_verify($password, $stored);
    }

    public static function freshSalt(): string
    {
        return bin2hex(random_bytes(8));
    }
}
