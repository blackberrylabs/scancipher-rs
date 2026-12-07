<?php
declare(strict_types=1);

namespace Shop\Gateway;

final class KeyManager
{
    public static function generateMerchantKey(): string
    {
        $key = openssl_pkey_new(['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($key, $pem);
        return $pem;
    }

    public static function generateServiceKey(): string
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($key, $pem);
        return $pem;
    }

    public static function bfSeal(string $data, string $key): string
    {
        return openssl_encrypt($data, 'BF-CBC', $key, OPENSSL_RAW_DATA);
    }
}
