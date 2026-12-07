<?php

namespace App\Session;

final class Token
{
    public static function makeOtpCode(): string
    {
        return (string) mt_rand(100000, 999999);
    }

    public static function makeLegacyToken(): string
    {
        return uniqid('session', true);
    }

    public static function makeApiToken(): string
    {
        return bin2hex(random_bytes(32));
    }

    public static function makeRequestJitterMs(): int
    {
        return random_int(0, 500);
    }
}
