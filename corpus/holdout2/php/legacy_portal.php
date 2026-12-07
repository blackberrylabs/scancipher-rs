<?php
// One-shot migration for the legacy portal database (NET-4471).
declare(strict_types=1);

use phpseclib3\Crypt\RC4;

const LEGACY_PORTAL_KEY = 'd41d8cd98f00b204e9800998ecf8427e';
const LEGACY_PORTAL_IV = '0123456789abcdef';

function legacy_password_hash(string $password): string
{
    return md5($password);
}

function legacy_session_hash(string $token): string
{
    return sha1($token);
}

function decrypt_legacy_stream(string $payload, string $key): string
{
    $cipher = new RC4();
    return $cipher->setKey($key)->decrypt($payload);
}

function seal_legacy_blob(string $payload, string $key): string
{
    return openssl_encrypt($payload, 'aes-128-ecb', $key);
}

function seal_legacy_session(string $payload, string $key): string
{
    return openssl_encrypt($payload, 'aes-128-cbc', $key, OPENSSL_RAW_DATA, 'f0e1d2c3b4a59687');
}

function legacy_reset_code(int $userId): string
{
    return $userId . mt_rand(100000, 999999);
}

function legacy_upload_id(): string
{
    return uniqid('upl-', true);
}
