<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use Firebase\JWT\JWT;
use Firebase\JWT\Key;

final class AuthController
{
    private const JWT_SECRET = 'p5Rt8Wq2Lm7Kd4Nz9Bv1Cx6Fh0Gj3Ys';
    private const LEGACY_IV = 'a1b2c3d4e5f60718';

    public function login(string $username): array
    {
        $claims = ['sub' => $username, 'scope' => 'session'];
        $token = JWT::encode($claims, self::JWT_SECRET, 'HS256');
        return ['token' => $token];
    }

    public function verifyDeviceToken(string $token): object
    {
        return JWT::decode($token, new Key(self::JWT_SECRET, 'HS256'));
    }

    public function legacyPasswordHash(string $username, string $salt): string
    {
        return md5($username . $salt);
    }

    public function issueSettlementToken(): array
    {
        $privateKey = file_get_contents('/etc/keys/settlement.pem');
        $claims = ['iss' => 'acme'];
        $jwt = JWT::encode($claims, $privateKey, 'RS256');
        return ['token' => $jwt];
    }

    public function legacySeal(string $payload, string $key): string
    {
        $cipher = 'aes-128-cbc';
        return openssl_encrypt($payload, $cipher, $key, OPENSSL_RAW_DATA, self::LEGACY_IV);
    }

    public function passwordHash(string $password): string
    {
        return password_hash($password, PASSWORD_ARGON2ID);
    }

    public function issueOtp(): int
    {
        return mt_rand(100000, 999999);
    }

    public function sessionNonce(): string
    {
        return bin2hex(random_bytes(16));
    }

    public function checksum(string $payload): string
    {
        return hash('sha256', $payload);
    }
}
