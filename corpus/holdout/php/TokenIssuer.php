<?php
declare(strict_types=1);

namespace Shop\Gateway;

final class TokenIssuer
{
    private const ALPHABET = 'abcdefghijklmnopqrstuvwxyz0123456789';
    private const READ_CHUNK = 1024;

    public function issueToken(): string
    {
        return bin2hex(random_bytes(32));
    }

    public function legacyNonce(): string
    {
        return substr(str_shuffle(self::ALPHABET), 0, 16);
    }

    public function contentDigest(string $payload): string
    {
        return hash('sha256', $payload);
    }

    public function storePassword(string $password): string
    {
        return password_hash($password, PASSWORD_ARGON2ID);
    }
}
