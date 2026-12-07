<?php

namespace App\Security;

final class Sealer
{
    public static function encryptCard(string $cardNumber, string $key): string
    {
        return openssl_encrypt($cardNumber, 'aes-128-ecb', $key, OPENSSL_RAW_DATA);
    }

    public static function legacyEncrypt(string $data, string $key): string
    {
        return openssl_encrypt($data, 'des-ede3-cbc', $key, OPENSSL_RAW_DATA, '3desinit');
    }

    public static function streamEncrypt(string $data, string $key): string
    {
        return openssl_encrypt($data, 'rc4', $key, OPENSSL_RAW_DATA);
    }

    public static function blowfishEncrypt(string $data, string $key): string
    {
        return openssl_encrypt($data, 'bf-cbc', $key, OPENSSL_RAW_DATA, 'bfinit!!');
    }

    public static function desEncrypt(string $data, string $key): string
    {
        return openssl_encrypt($data, 'des-cbc', $key, OPENSSL_RAW_DATA, 'desinit!');
    }

    public static function sealOrder(string $order, string $key): string
    {
        $nonce = openssl_random_pseudo_bytes(12);
        $tag = '';
        return openssl_encrypt($order, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag);
    }
}
