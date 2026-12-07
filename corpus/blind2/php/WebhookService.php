<?php

declare(strict_types=1);

namespace App\Webhooks;

final class WebhookService
{
    private const SIGNING_KEY = 'whsec_4Rt7Nm2Kp9Ld5Wq8Bx3Cv6Fh1Gj0Yz';

    public function sign(string $payload): string
    {
        return sodium_crypto_sign_detached($payload, $this->secretKey());
    }

    public function verify(string $payload, string $signature): bool
    {
        return sodium_crypto_sign_verify_detached($signature, $payload, $this->publicKey());
    }

    public function rotateGatewayKey(): string
    {
        $config = ['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA];
        $resource = openssl_pkey_new($config);
        openssl_pkey_export($resource, $pem);
        return $pem;
    }

    public function legacyIv(): string
    {
        return hex2bin('000102030405060708090a0b0c0d0e0f');
    }

    public function legacyDigest(string $payload): string
    {
        return sha1($payload);
    }

    public function mac(string $payload): string
    {
        $key = (string) getenv('WEBHOOK_MAC');
        return hash_hmac('sha256', $payload, $key);
    }

    public function nonce(): string
    {
        return sodium_crypto_generichash(random_bytes(32));
    }

    private function secretKey(): string
    {
        return sodium_crypto_sign_secretkey(self::SIGNING_KEY);
    }

    private function publicKey(): string
    {
        return sodium_crypto_sign_publickey(self::SIGNING_KEY);
    }
}
