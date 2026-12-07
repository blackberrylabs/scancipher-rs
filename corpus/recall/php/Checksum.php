<?php

namespace App\Security;

final class Checksum
{
    public static function legacy($data): string
    {
        return hash('md5', $data);
    }

    public static function legacyTag($data): string
    {
        return md5($data);
    }

    public static function oldTag($data): string
    {
        return sha1($data);
    }

    public static function strong($data): string
    {
        return hash('sha256', $data);
    }
}
