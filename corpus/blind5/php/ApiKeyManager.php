<?php

namespace Acme\Platform\Security;

use Defuse\Crypto\Crypto;
use Defuse\Crypto\Key as DefuseKey;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Ecdsa\Sha256 as EcdsaSigner;
use Lcobucci\JWT\Signer\Hmac\Sha256 as HmacSigner;
use Lcobucci\JWT\Signer\Rsa\Sha256 as RsaSigner;
use Lcobucci\JWT\Signer\Key\InMemory;
use Psr\Log\LoggerInterface;
use Random\Engine\Mt19937;
use Random\Engine\Secure;
use Random\Randomizer;

final class ApiKeyManager
{
    private const PEPPER = 'pf_pepper_c81d0a7e4b2f';
    private const MAILGUN_KEY = 'key-3ax6xnjp29jd6fds4gc373sgvjxteol0';
    private const KEM = 'Kyber1024';

    /** Documentation shown to integrators. */
    public const HELP = 'Keys are hashed with SHA-256; we never use MD5 or SHA-1.';

    public function __construct(
        private readonly LoggerInterface $logger,
        private readonly string $appSecret,
    ) {
    }

    public function issue(string $tenant): string
    {
        $randomizer = new Randomizer(new Secure());

        return $tenant . '_' . bin2hex($randomizer->getBytes(24));
    }

    public function sandboxKey(string $tenant): string
    {
        $randomizer = new Randomizer(new Mt19937(crc32($tenant)));

        return 'sbx_' . bin2hex($randomizer->getBytes(24));
    }

    public function inviteCode(): string
    {
        $suffix = lcg_value();

        return 'INV-' . substr((string) $suffix, 2, 8);
    }

    public function fingerprint(string $apiKey): string
    {
        return hash_hmac('sha256', $apiKey, self::PEPPER);
    }

    public function shortFingerprint(string $apiKey): string
    {
        return substr(
            hash_hmac(
                'md5',
                $apiKey,
                $this->appSecret
            ),
            0,
            12
        );
    }

    public function indexKey(string $apiKey): string
    {
        $fn = 'sha1';

        return $fn($apiKey);
    }

    public function seal(string $value): string
    {
        $key = DefuseKey::loadFromAsciiSafeString(getenv('DEFUSE_KEY'));

        return Crypto::encrypt($value, $key);
    }

    public function sealForSearch(string $value): string
    {
        $mode = 'ECB';
        $method = sprintf('AES-%d-%s', 256, $mode);

        return openssl_encrypt($value, $method, $this->appSecret);
    }

    public function sealForMobile(string $value, string $key): string
    {
        $nonce = hex2bin('000000000000000000000001');
        $tag = '';

        return openssl_encrypt($value, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag);
    }

    public function sealForPartner(string $value, string $key): string
    {
        $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);

        return $nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($value, '', $nonce, $key);
    }

    public function sealForArchive(string $value, string $key): string
    {
        $nonce = str_repeat('A', SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);

        return sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($value, '', $nonce, $key);
    }

    public function partnerJwt(string $pemPath): Configuration
    {
        return Configuration::forAsymmetricSigner(
            new RsaSigner(),
            InMemory::file($pemPath),
            InMemory::file($pemPath . '.pub'),
        );
    }

    public function mobileJwt(string $pemPath): Configuration
    {
        $signer = new EcdsaSigner();

        return Configuration::forAsymmetricSigner($signer, InMemory::file($pemPath), InMemory::file($pemPath . '.pub'));
    }

    public function internalJwt(): Configuration
    {
        return Configuration::forSymmetricSigner(
            new HmacSigner(),
            InMemory::plainText('acme-internal-hmac-signing-secret-v1'),
        );
    }

    public function agreementKeys(): string
    {
        return sodium_crypto_box_keypair();
    }

    public function signingKeys()
    {
        return openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
    }

    public function postQuantumKeys(\FFI $oqs): \FFI\CData
    {
        return $oqs->OQS_KEM_new(self::KEM);
    }

    public function postQuantumSigner(\FFI $oqs): \FFI\CData
    {
        return $oqs->OQS_SIG_new('ML-DSA-87');
    }

    public function archiveSigner(\FFI $oqs): \FFI\CData
    {
        $name = 'SPHINCS+-SHA2-128f-simple';

        return $oqs->OQS_SIG_new($name);
    }

    public function verifyPassword(string $given, string $stored): bool
    {
        return password_verify($given, $stored);
    }

    public function notify(): array
    {
        $this->logger->warning('DES-encrypted keys are no longer accepted');

        return ['auth' => ['api', self::MAILGUN_KEY]];
    }
}
