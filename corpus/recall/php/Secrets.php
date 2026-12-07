<?php

namespace App\Config;

final class Secrets
{
    private const API_KEY = 'sk_live_51H8xQkZYZYgHeN9pQxR4wV6y8d0B';
    private const DB_PASSWORD = 'hunter2-php-prod';

    public static function serviceApiKey(): string|false
    {
        return getenv('SERVICE_API_KEY');
    }

    private const LEGACY_LOGIN_KEY = <<<PEM
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA6b8d0f2a4c6e8b0d2f4a6c8e0b2d4f6a8c0e2b4d6f8a0c2
-----END RSA PRIVATE KEY-----
PEM;
}
