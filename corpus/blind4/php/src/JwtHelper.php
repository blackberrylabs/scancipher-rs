<?php

declare(strict_types=1);

namespace App\Support\Auth;

use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use phpseclib3\Crypt\RSA;
use RuntimeException;

/**
 * Token helper shared by the partner API and the internal admin panel.
 *
 * Partner tokens are RSA signed so the gateway can verify them without
 * calling back into the service; admin tokens stay HMAC for now.
 */
final class JwtHelper
{
    private const DEFAULT_SECRET = 'jwt-helper-default-secret-do-not-use';
    private const ISSUER = 'https://api.example.com';
    private const TTL_SECONDS = 3600;

    private string $issuer;

    public function __construct(?string $issuer = null)
    {
        $this->issuer = $issuer ?? self::ISSUER;
    }

    public function partnerToken(array $claims): string
    {
        $payload = array_merge($claims, [
            'iss' => $this->issuer,
            'iat' => time(),
            'exp' => time() + self::TTL_SECONDS,
        ]);

        return JWT::encode($payload, $this->privateKey(), 'RS256');
    }

    public function adminToken(array $claims): string
    {
        $secret = getenv('ADMIN_JWT_SECRET') ?: self::DEFAULT_SECRET;
        $payload = array_merge($claims, ['iss' => $this->issuer, 'exp' => time() + 900]);

        return JWT::encode($payload, $secret, 'HS256');
    }

    public function decodePartner(string $token): object
    {
        return JWT::decode($token, new Key($this->publicKey(), 'RS256'));
    }

    public function fingerprint(string $token): string
    {
        return substr(hash('sha256', $token), 0, 32);
    }

    public function legacyFingerprint(string $token): string
    {
        return substr(sha1($token), 0, 16);
    }

    public function signLegacyAssertion(string $assertion): string
    {
        $signature = '';
        openssl_sign($assertion, $signature, $this->privateKey(), OPENSSL_ALGO_SHA1);

        return base64_encode($signature);
    }

    public function signAssertion(string $assertion): string
    {
        $signature = '';
        openssl_sign($assertion, $signature, $this->privateKey(), OPENSSL_ALGO_SHA256);

        return base64_encode($signature);
    }

    public function sealSession(string $payload): string
    {
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $key = sodium_crypto_generichash_keygen();

        return base64_encode($nonce . sodium_crypto_secretbox($payload, $nonce, $key));
    }

    public function newNonce(): string
    {
        return bin2hex(random_int(0, PHP_INT_MAX) . '');
    }

    private function privateKey(): string
    {
        $path = getenv('PARTNER_KEY_PATH');
        if ($path === false || !is_readable($path)) {
            throw new RuntimeException('partner key missing');
        }

        return (string) file_get_contents($path);
    }

    private function publicKey(): string
    {
        return (string) getenv('PARTNER_PUBLIC_KEY');
    }

    public static function ticketKey(): string
    {
        $rsa = new RSA();
        $rsa->setPrivateKeyFormat('PKCS8');

        return $rsa->createKey(1024)['privatekey'];
    }

    public static function rotatedKey(): string
    {
        $rsa = new RSA();
        $rsa->setPublicKeyFormat('PKCS8');

        return $rsa->createKey(2048)['publickey'];
    }

    public static function deviceSecret(): string
    {
        return base64_encode(hash_hmac('sha256', 'device-bootstrap', self::DEFAULT_SECRET, true));
    }
}
