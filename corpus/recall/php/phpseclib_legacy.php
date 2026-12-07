<?php
// phpseclib legacy paths and the PHP hash functions.
use phpseclib3\Crypt\DES;
use phpseclib3\Crypt\RC4;
use phpseclib3\Crypt\Blowfish;
use phpseclib3\Crypt\TripleDES;
use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\ED25519;

function legacy_config_decrypt(string $payload, string $key): string
{
    $cipher = new DES();
    return $cipher->setKey($key)->decrypt($payload);
}

function legacy_stream_decrypt(string $payload, string $key): string
{
    $cipher = new RC4();
    return $cipher->setKey($key)->decrypt($payload);
}

function legacy_backup_decrypt(string $payload, string $key): string
{
    $cipher = new Blowfish();
    return $cipher->setKey($key)->decrypt($payload);
}

function legacy_export_decrypt(string $payload, string $key): string
{
    $cipher = new TripleDES();
    return $cipher->setKey($key)->decrypt($payload);
}

function legacy_device_key(): RSA
{
    return RSA::createKey(512);
}

function legacy_meter_key(): EC
{
    return EC::createKey('secp112r2');
}

function meter_curve_key(): EC
{
    return EC::createKey('prime256v1');
}

function meter_attestation(string $message, ED25519 $key): string
{
    return $key->sign($message);
}

function legacy_cache_tag(string $sealed): string
{
    return hash('md5', $sealed);
}

function legacy_order_tag(string $sealed): string
{
    return hash('sha1', $sealed);
}

function legacy_hmac_tag(string $sealed, string $key): string
{
    return hash_hmac('md5', $sealed, $key);
}

function legacy_hmac_order(string $sealed, string $key): string
{
    return hash_hmac('sha1', $sealed, $key);
}

function modern_cache_tag(string $sealed): string
{
    return hash('sha256', $sealed);
}

function modern_hmac_tag(string $sealed, string $key): string
{
    return hash_hmac('sha256', $sealed, $key);
}

function modern_seal(string $payload, string $key, string $nonce): string
{
    return openssl_encrypt($payload, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce);
}
