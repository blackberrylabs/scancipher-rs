<?php

namespace App\Legacy;

final class LegacyCrypto
{
    private const HASH_ALGO = 'md5';
    private const CIPHER_METHOD = 'des-ede3-cbc';

    public static function legacySign($data, $privateKey)
    {
        openssl_sign($data, $signature, $privateKey, OPENSSL_ALGO_SHA1);
        return base64_encode($signature);
    }

    public static function legacyDigest($data)
    {
        return hash('md5', $data);
    }

    public static function makeToken($length = 32)
    {
        $alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
        return substr(str_shuffle($alphabet), 0, $length);
    }

    public static function pickCouponCode()
    {
        return array_rand(['A1', 'B2', 'C3', 'D4']);
    }

    public static function makeLegacyCode()
    {
        return (string) rand(100000, 999999);
    }

    public static function makeOtp()
    {
        return random_int(100000, 999999);
    }

    public static function strongDigest($data)
    {
        return hash('sha256', $data);
    }
}
