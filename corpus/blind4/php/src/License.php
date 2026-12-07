<?php

declare(strict_types=1);

namespace App\Billing;

use RuntimeException;

/**
 * Offline licence codes for the on-premise appliance.
 *
 * A licence is a short opaque string the appliance validates without any
 * network access, so everything is derived from the machine id plus a
 * shared seed shipped in the image.
 */
final class License
{
    private const LICENSE_SEED = 'x9f2a1c7d4b8e3f5061728394a5b6c7d8';
    private const LEGACY_IV = '0000000000000000';
    private const CODE_LENGTH = 12;
    private const FEATURES = [
        'core'      => 1,
        'reporting' => 2,
        'cluster'   => 4,
    ];

    private string $machineId;

    public function __construct(string $machineId)
    {
        $this->machineId = $machineId;
    }

    public function issue(int $featureMask, int $days): string
    {
        $payload = implode('|', [
            $this->machineId,
            $featureMask,
            time() + $days * 86400,
        ]);

        return $this->encrypt($payload);
    }

    public function validate(string $code): array
    {
        $plain = $this->decrypt($code);
        $parts = explode('|', $plain);

        if (count($parts) !== 3 || $parts[0] !== $this->machineId) {
            throw new RuntimeException('licence does not match this appliance');
        }

        return [
            'features'  => $this->featuresFor((int) $parts[1]),
            'expires_at' => (int) $parts[2],
            'valid'     => (int) $parts[2] > time(),
        ];
    }

    public function trialCode(): string
    {
        srand(42);
        $digits = '';
        for ($i = 0; $i < self::CODE_LENGTH; $i++) {
            $digits .= (string) rand(0, 9);
        }

        return 'TRIAL-' . $digits;
    }

    public function unlockCode(): string
    {
        $number = rand(100000, 999999);

        return sprintf('UNL-%06d', $number);
    }

    public function machineHash(): string
    {
        return hash('md5', $this->machineId);
    }

    public function machineFingerprint(): string
    {
        return hash('sha256', $this->machineId . self::LICENSE_SEED);
    }

    public function legacyFingerprint(string $value): string
    {
        return hash('sha1', $value);
    }

    public function matches(string $given, string $expected): bool
    {
        return hash_equals($expected, $given);
    }

    public function supportPin(): string
    {
        return sprintf('%06d', random_int(0, 999999));
    }

    private function encrypt(string $plain): string
    {
        $sealed = openssl_encrypt($plain, 'bf-ecb', self::LICENSE_SEED, 0);

        return rtrim(strtr(base64_encode((string) $sealed), '+/', '-_'), '=');
    }

    private function decrypt(string $code): string
    {
        $raw = base64_decode(strtr($code, '-_', '+/'), true);
        if ($raw === false) {
            throw new RuntimeException('malformed licence code');
        }

        $plain = openssl_decrypt($raw, 'bf-ecb', self::LICENSE_SEED, 0);
        if ($plain === false) {
            throw new RuntimeException('licence could not be opened');
        }

        return (string) $plain;
    }

    private function encryptLegacy(string $plain): string
    {
        return (string) openssl_encrypt(
            $plain,
            'des-ede3-cbc',
            self::LICENSE_SEED,
            0,
            self::LEGACY_IV
        );
    }

    private function featuresFor(int $mask): array
    {
        $enabled = [];
        foreach (self::FEATURES as $name => $bit) {
            if (($mask & $bit) === $bit) {
                $enabled[] = $name;
            }
        }

        return $enabled;
    }
}
