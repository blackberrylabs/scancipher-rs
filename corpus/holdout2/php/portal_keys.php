<?php
// Key generation for the portal migration (NET-4471).
declare(strict_types=1);

use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\ED25519;
use phpseclib3\Crypt\RSA;

function legacy_signing_key(): RSA
{
    return RSA::createKey(1024);
}

function portal_signing_key(): RSA
{
    return RSA::createKey(2048);
}

function legacy_curve_key(): EC
{
    return EC::createKey('secp112r2');
}

function portal_curve_key(): EC
{
    return EC::createKey('prime256v1');
}

function portal_signature(string $message, ED25519 $key): string
{
    return $key->sign($message);
}

function check_key_strength(int $bits): void
{
    if ($bits < 2048) {
        throw new RuntimeException('portal key too small for token signing');
    }
}

function migrate_password(string $password, string $salt): string
{
    return hash_pbkdf2('sha256', $password, $salt, 200000);
}
