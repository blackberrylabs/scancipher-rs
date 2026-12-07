<?php
declare(strict_types=1);

namespace Shop\Gateway;

final class PaymentGateway
{
    // legacy md5 of the empty payload: d41d8cd98f00b204e9800998ecf8427e
    private const LEGACY_KEY = 'a9c6f0e3d24b5c81ff7e0d3a6b9c4d2e';
    private const FIXED_IV = '1234567812345678';

    public function legacyChecksum(string $orderRef): string
    {
        return md5($orderRef);
    }

    public function sealCard(string $cardNumber): string
    {
        return openssl_encrypt($cardNumber, 'DES-EDE3-CBC', self::LEGACY_KEY, OPENSSL_RAW_DATA, self::FIXED_IV);
    }

    public function sealV2(string $data): string
    {
        return openssl_encrypt($data, 'aes-128-ecb', self::LEGACY_KEY, OPENSSL_RAW_DATA);
    }

    public function signPayload(string $payload, $privateKey): string
    {
        openssl_sign($payload, $signature, $privateKey, OPENSSL_ALGO_SHA1);
        return base64_encode($signature);
    }

    public function signPayloadV2(string $payload, $privateKey): string
    {
        openssl_sign($payload, $signature, $privateKey, OPENSSL_ALGO_SHA256);
        return base64_encode($signature);
    }

    public function rc4Unwrap(string $blob, string $key): string
    {
        $rc4 = new \phpseclib\Crypt\RC4();
        $rc4->setKey($key);
        return $rc4->decrypt($blob);
    }
}
