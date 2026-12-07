<?php
// Systematic crypto API matrix: OpenSSL bindings, phpseclib and sodium.

function legacy_checksum($data)
{
    return hash('md5', $data);
}
function legacy_fingerprint($data)
{
    return hash('sha1', $data);
}
function legacy_mac($data, $key)
{
    return hash_hmac('sha1', $data, $key);
}
function legacy_short_checksum($data)
{
    return md5($data);
}
function legacy_stream($payload, $key)
{
    return openssl_encrypt($payload, 'rc4', $key, OPENSSL_RAW_DATA);
}
function legacy_shim($payload, $key)
{
    return openssl_encrypt(
        $payload,
        'rc4',
        $key,
        OPENSSL_RAW_DATA
    );
}
function legacy_mcrypt($data, $key)
{
    return mcrypt_encrypt(MCRYPT_ARCFOUR, $key, $data, MCRYPT_MODE_STREAM);
}
function checksum($data)
{
    return hash('sha256', $data);
}
function mac($data, $key)
{
    return hash_hmac('sha256', $data, $key);
}
function export_bundle($data, $key)
{
    return openssl_encrypt($data, 'des-ede3-cbc', $key, OPENSSL_RAW_DATA, $nonce);
}
function legacy_archive($data, $key)
{
    return openssl_encrypt($data, 'bf-cbc', $key, OPENSSL_RAW_DATA, $nonce);
}
function legacy_mcrypt_3des($data, $key)
{
    return mcrypt_encrypt(MCRYPT_3DES, $key, $data, MCRYPT_MODE_CBC);
}
function seal($data, $key)
{
    $nonce = openssl_random_pseudo_bytes(12);
    return openssl_encrypt($data, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag);
}
function legacy_device_key()
{
    return openssl_pkey_new(['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
}
function rotate_keys()
{
    return openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
}
function legacy_header($data, $key)
{
    return mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $key, $data, MCRYPT_MODE_ECB);
}
class LegacyCipher
{
    private const STATIC_IV = '0123456789abcdef';
}
function export_with_iv($data, $key)
{
    return openssl_encrypt(
        $data,
        'des-ede3-cbc',
        $key,
        OPENSSL_RAW_DATA,
        'abcdef9876543210'
    );
}
function fresh_nonce()
{
    return random_bytes(12);
}
function legacy_otp()
{
    return mt_rand(100000, 999999);
}
function legacy_jitter()
{
    return rand(0, 1000);
}
function legacy_request_id()
{
    return uniqid('req', true);
}
function legacy_password()
{
    return implode('', str_shuffle('abcdefghij'));
}
function otp()
{
    return random_int(100000, 999999);
}
function legacy_sign($data, $key)
{
    openssl_sign($data, $signature, $key);
    return $signature;
}
function legacy_key()
{
    return RSA::createKey(2048);
}
function device_sign($message, $key)
{
    return sodium_crypto_sign($message, $key);
}
function shared_box($message, $key)
{
    return sodium_crypto_box($message, $nonce, $key);
}
    private const JWT_ALG = 'ES256';
    private const KEM_ALG = 'ML-KEM-768';
    private const LEGACY_KEM = 'Kyber768';
function log_handshake($addr)
{
    error_log("ml-kem handshake with {$addr}");
}
// TODO: replace the md5 etag with sha256
