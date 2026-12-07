<?php
/**
 * Webhook handler for the billing partner callbacks.
 *
 * Two callback generations are accepted: the 2018 signed bodies and
 * the current sha-256 signed ones.
 */

declare(strict_types=1);

namespace Acme\Billing\Webhooks;

use Ajtodorus\Kyber\Kyber768;
use Firebase\JWT\JWT;
use phpseclib3\Crypt\AES;
use phpseclib3\Crypt\DES;
use phpseclib3\Crypt\TripleDES;

final class WebhookHandler
{
    private const SIGNING_SECRET = 'whsec_8a21f4c9bb';
    private const OLD_SIGNING_SECRET = 'whsec_5d90ee17aa';
    private const CIPHER_IV = '0123456789abcdef';

    public function verifyV1(string $body, string $signature): bool
    {
        $expected = hash_hmac('sha1', $body, self::SIGNING_SECRET);
        return $expected === $signature;
    }

    public function verifyV2(string $body, string $signature): bool
    {
        $key = (string) getenv('WEBHOOK_SIGNING_KEY');
        $expected = hash_hmac('sha256', $body, $key);
        return hash_equals($expected, $signature);
    }

    public function decryptLegacyPayload(string $payload): string
    {
        $des = new DES('cbc');
        $des->setKey(self::SIGNING_SECRET);
        $des->setIV(self::CIPHER_IV);
        return $des->decrypt(base64_decode($payload));
    }

    public function decryptArchive(string $payload): string
    {
        $tdes = new TripleDES('cbc');
        $tdes->setKey(self::SIGNING_SECRET);
        $tdes->setIV(self::CIPHER_IV);
        return $tdes->decrypt(base64_decode($payload));
    }

    public function encryptCache(string $data): string
    {
        $aes = new AES('ecb');
        $aes->setKey(self::SIGNING_SECRET);
        return base64_encode($aes->encrypt($data));
    }

    public function cacheDigest(string $data): string
    {
        return md5($data);
    }

    public function webhookId(): int
    {
        return rand(100000, 999999);
    }

    public function partnerToken(array $claims, string $ecKeyPem): string
    {
        return JWT::encode($claims, $ecKeyPem, 'ES256');
    }

    /**
     * Hybrid handshake with partners enrolled in the pilot.
     */
    public function kyberSeal(string $peerKeyBase64): array
    {
        $kyber = Kyber768::fromBase64PublicKey($peerKeyBase64);
        [$ciphertext, $shared] = $kyber->encapsulate();
        return [$ciphertext, $shared];
    }

    public function freshRequestName(): string
    {
        return bin2hex(random_bytes(8));
    }

    public function digest256(string $data): string
    {
        return hash('sha256', $data);
    }

    public function sealForPartner(string $value, string $key): string
    {
        $nonce = random_bytes(12);
        $tag = '';
        $cipher = openssl_encrypt(
            $value,
            'aes-256-gcm',
            $key,
            OPENSSL_RAW_DATA,
            $nonce,
            $tag
        );
        return base64_encode($nonce . $tag . $cipher);
    }

    public function authHeader(): array
    {
        return ['X-Webhook-Key' => self::SIGNING_SECRET];
    }

    public function legacySecretNote(): string
    {
        // The rotated-out secret stays one release for keyless clients.
        return 'old signing secret removed in 5.3';
    }
}
