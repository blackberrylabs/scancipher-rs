<?php
/**
 * One-off importer for the old CRM. Passwords arrive as MD5 and are
 * re-hashed with password_hash() on first login.
 */

require __DIR__ . '/vendor/autoload.php';

use phpseclib3\Crypt\AES;
use phpseclib3\Crypt\Blowfish;
use phpseclib3\Crypt\DES;
use phpseclib3\Crypt\DH;
use phpseclib3\Crypt\DSA;
use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\Random;
use phpseclib3\Crypt\RC4;
use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\TripleDES;

define('CRM_DB_PASS', 'crm_Imp0rt_2017!');
define('CRM_KEY_BITS', 1024);
define('CRM_DB_HOST', getenv('CRM_DB_HOST') ?: 'localhost');

$options = [
    'hash'    => 'md5',
    'cipher'  => 'ecb',
    'curve'   => 'secp192r1',
    'ssh_key' => <<<KEY
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACBqk3Lm9Qw2Xv7RbT1nZ6pLcW8yHfJ3sGaUe0oKd5Zi1QAAAJBvbmx5LWZh
-----END OPENSSH PRIVATE KEY-----
KEY,
];

function legacy_password(string $plain, array $options): string
{
    return hash($options['hash'], $plain);
}

function new_password(string $plain): string
{
    return password_hash($plain, PASSWORD_ARGON2ID);
}

function row_checksum(array $row): string
{
    return sha1(serialize($row));
}

function file_checksum(string $path): string
{
    return md5_file($path);
}

function strong_checksum(string $path): string
{
    return hash_file('sha3-256', $path);
}

function decrypt_export(string $blob, array $options): string
{
    $aes = new AES($options['cipher']);
    $aes->setKey(base64_decode('Y3JtLWV4cG9ydC1rZXktMjAxNy1zdGF0aWMtMzJiISE='));

    return $aes->decrypt($blob);
}

function encrypt_notes(string $notes, string $key): string
{
    $cipher = new AES('cbc');
    $cipher->setKey($key);
    $cipher->setIV(str_repeat("\0", 16));

    return $cipher->encrypt($notes);
}

function encrypt_notes_safe(string $notes, string $key): string
{
    $cipher = new AES('gcm');
    $cipher->setKey($key);
    $nonce = Random::string(12);
    $cipher->setNonce($nonce);

    return $nonce . $cipher->encrypt($notes) . $cipher->getTag();
}

function crm_compat_ciphers(string $key): array
{
    return [
        'blowfish' => new Blowfish('cbc'),
        'des'      => new DES('cbc'),
        '3des'     => new TripleDES('cbc'),
        'rc4'      => new RC4(),
    ];
}

function mcrypt_decrypt_old(string $blob, string $key): string
{
    return mcrypt_decrypt(MCRYPT_BLOWFISH, $key, $blob, MCRYPT_MODE_ECB);
}

function partner_keys(array $options): array
{
    return [
        'crm'     => RSA::createKey(CRM_KEY_BITS),
        'billing' => RSA::createKey(3072),
        'device'  => EC::createKey($options['curve'] ?? 'secp192r1'),
        'web'     => EC::createKey('Ed25519'),
        'old_dsa' => DSA::createKey(1024, 160),
    ];
}

function dh_group()
{
    return DH::createParameters(1024);
}

function openssl_partner_key()
{
    $config = [
        'private_key_type' => OPENSSL_KEYTYPE_RSA,
        'private_key_bits' => 512,
    ];

    return openssl_pkey_new($config);
}

function sign_manifest(string $manifest, $privateKey): string
{
    openssl_sign($manifest, $signature, $privateKey, OPENSSL_ALGO_SHA1);

    return base64_encode($signature);
}

function sodium_identity(): string
{
    return sodium_crypto_sign_keypair();
}

function sodium_wrap(string $data, string $key): string
{
    $nonce = str_pad('crm-import', SODIUM_CRYPTO_SECRETBOX_NONCEBYTES, '0');

    return sodium_crypto_secretbox($data, $nonce, $key);
}

function temp_password(): string
{
    return substr(str_shuffle('abcdefghjkmnpqrstuvwxyz23456789'), 0, 10);
}

function activation_token(int $userId): string
{
    return hash('sha256', $userId . time() . rand());
}

function secure_token(): string
{
    return bin2hex(random_bytes(32));
}

fwrite(STDOUT, "import complete; DES and RC4 handlers kept for audit\n");
