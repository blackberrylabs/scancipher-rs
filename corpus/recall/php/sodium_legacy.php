<?php
/**
 * Legacy crypto for the billing connector: sodium signatures and the
 * 2019 mcrypt exports.
 */
declare(strict_types=1);

final class SodiumLegacy
{
    public function signTicket(string $message, string $secretKey): string
    {
        return sodium_crypto_sign($message, $secretKey);
    }

    public function signDetached(string $message, string $secretKey): string
    {
        return sodium_crypto_sign_detached($message, $secretKey);
    }

    public function sealPartnerPayload(string $plaintext, string $peerPublicKey): string
    {
        return sodium_crypto_box($plaintext, random_bytes(24), $peerPublicKey);
    }

    public function openPartnerPayload(string $ciphertext, string $keypair): string
    {
        return sodium_crypto_box_open($ciphertext, random_bytes(24), $keypair);
    }

    public function channelKeypair(string $seed): string
    {
        $pair = sodium_crypto_kx_seed_keypair($seed);
        return sodium_bin2hex($pair);
    }

    public function decryptRc4Stream(string $stream, string $key): string
    {
        return mcrypt_decrypt(MCRYPT_ARCFOUR, $key, $stream, 'stream', '');
    }

    public function decryptDesRow(string $row, string $key): string
    {
        return mcrypt_decrypt(MCRYPT_DES, $key, $row, 'cbc', '');
    }

    public function decryptTripleRow(string $row, string $key): string
    {
        return mcrypt_decrypt(MCRYPT_3DES, $key, $row, 'cbc', '');
    }

    public function decryptBlowfishRow(string $row, string $key): string
    {
        return mcrypt_decrypt(MCRYPT_BLOWFISH, $key, $row, 'cbc', '');
    }

    public function decryptLegacyArchive(string $blob, string $key, string $iv): string
    {
        return mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $key, $blob, MCRYPT_MODE_ECB, $iv);
    }

    public function sealAuditEvent(string $plain, string $key): string
    {
        $nonce = random_bytes(24);
        return sodium_crypto_secretbox($plain, $nonce, $key);
    }

    public function auditTag(string $payload, string $key): string
    {
        return sodium_crypto_auth($payload, $key);
    }

    public function digest(string $payload): string
    {
        return sodium_crypto_generichash($payload);
    }
}
