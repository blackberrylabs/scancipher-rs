<?php

namespace App\Security;

final class KeyFactory
{
    public static function makeLegacyKey(): string
    {
        $resource = openssl_pkey_new([
            'private_key_bits' => 1024,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        openssl_pkey_export($resource, $pem);
        return $pem;
    }

    public static function makeServiceKey(): string
    {
        $resource = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        openssl_pkey_export($resource, $pem);
        return $pem;
    }

    public static function makeLegacyCurveKey(): string
    {
        $resource = openssl_pkey_new(['curve_name' => 'secp112r1']);
        openssl_pkey_export($resource, $pem);
        return $pem;
    }

    public static function makeDeviceKey(): string
    {
        $resource = openssl_pkey_new(['curve_name' => 'prime256v1']);
        openssl_pkey_export($resource, $pem);
        return $pem;
    }
}
