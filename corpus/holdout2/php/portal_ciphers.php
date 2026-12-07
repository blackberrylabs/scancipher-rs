<?php
// Block ciphers and helpers for the legacy portal migration (NET-4471).
declare(strict_types=1);

use phpseclib3\Crypt\DES;
use phpseclib3\Crypt\TripleDES;

function decrypt_legacy_config(string $payload, string $key): string
{
    $cipher = new DES();
    return $cipher->setKey($key)->decrypt($payload);
}

function decrypt_legacy_export(string $payload, string $key): string
{
    $cipher = new TripleDES();
    return $cipher->setKey($key)->decrypt($payload);
}

function migration_ticket(): string
{
    return bin2hex(random_bytes(16));
}

function migration_salt(): string
{
    return bin2hex(openssl_random_pseudo_bytes(16));
}

function modern_seal(string $payload, string $key, string $nonce): string
{
    return openssl_encrypt($payload, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce);
}
