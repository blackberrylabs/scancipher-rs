<?php

declare(strict_types=1);

namespace App\Crypto;

final class EncryptionService
{
    private const LEGACY_PEM = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg...\n-----END PRIVATE KEY-----\n";

    public function legacyRsaKey(): string
    {
        $config = ['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA];
        $resource = openssl_pkey_new($config);
        openssl_pkey_export($resource, $pem);
        return $pem;
    }

    public function legacyEcKey(): string
    {
        $config = ['curve_name' => 'secp112r2', 'private_key_type' => OPENSSL_KEYTYPE_EC];
        $resource = openssl_pkey_new($config);
        openssl_pkey_export($resource, $pem);
        return $pem;
    }

    public function modernEcKey(): string
    {
        $config = ['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC];
        $resource = openssl_pkey_new($config);
        openssl_pkey_export($resource, $pem);
        return $pem;
    }

    public function legacyBlowfishSeal(string $payload, string $key): string
    {
        return openssl_encrypt($payload, 'bf-cbc', $key, OPENSSL_RAW_DATA, $this->iv());
    }

    public function digest(string $payload): string
    {
        return openssl_digest($payload, 'sha256');
    }

    public function thumbprint(string $pem): string
    {
        return hash('sha256', $pem);
    }

    public function exportLegacyKeyThumbprint(): string
    {
        return sha1(self::LEGACY_PEM);
    }

    public function legacyNonce(): string
    {
        return (string) mt_rand(100000, 999999);
    }

    private function iv(): string
    {
        return '7c3a9f5e2d8b1c04';
    }
}
