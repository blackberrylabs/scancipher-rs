<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Models\Order;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;

/**
 * Checkout flow. The payment provider still signs callbacks with MD5.
 */
class CheckoutController extends Controller
{
    private const PROVIDER_SECRET = 'prov_sec_4Hk9Qm2Vx7Rb1nT6';

    private const COOKIE_CIPHER = 'aes-128-ecb';

    private const IV = '1234567812345678';

    private array $jwt = [
        'alg' => 'RS512',
        'ttl' => 900,
    ];

    public function callbackSignature(Order $order): string
    {
        $base = implode(':', [$order->id, $order->total, self::PROVIDER_SECRET]);

        return md5($base);
    }

    public function orderHash(Order $order): string
    {
        return hash('sha256', $order->toJson());
    }

    public function receiptHash(Order $order): string
    {
        $algo = config('shop.receipt_hash', 'sha1');

        return hash($algo, $order->toJson());
    }

    public function cartToken(array $cart): string
    {
        return openssl_encrypt(
            json_encode($cart),
            self::COOKIE_CIPHER,
            config('app.key'),
        );
    }

    public function exportOrder(Order $order, string $key): string
    {
        return openssl_encrypt($order->toJson(), 'aes-256-cbc', $key, 0, self::IV);
    }

    public function exportOrderSafe(Order $order, string $key): string
    {
        $iv = random_bytes(16);
        $body = openssl_encrypt($order->toJson(), 'aes-256-cbc', $key, OPENSSL_RAW_DATA, $iv);

        return base64_encode($iv . $body);
    }

    public function warehouseFeed(string $payload): string
    {
        $key = hash('sha256', self::PROVIDER_SECRET, true);
        $iv = substr($key, 0, 16);

        return openssl_encrypt($payload, 'aes-256-ctr', $key, OPENSSL_RAW_DATA, $iv);
    }

    public function terminalFeed(string $payload, string $key): string
    {
        return openssl_encrypt($payload, 'des-ede3-cbc', $key, 0, random_bytes(8));
    }

    public function printerFeed(string $payload, string $key): string
    {
        return openssl_encrypt($payload, 'rc4', $key);
    }

    public function couponCode(): string
    {
        $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
        $code = '';
        for ($i = 0; $i < 8; $i++) {
            $code .= $chars[mt_rand(0, strlen($chars) - 1)];
        }

        return $code;
    }

    public function guestToken(): string
    {
        return md5(uniqid('', true));
    }

    public function resetCode(Order $order): int
    {
        mt_srand($order->id);

        return mt_rand(100000, 999999);
    }

    public function otp(): int
    {
        return random_int(100000, 999999);
    }

    public function csrf(): string
    {
        return Str::random(40);
    }

    public function bannerIndex(array $banners): int
    {
        return array_rand($banners);
    }

    public function portalToken(Order $order, string $privateKey): string
    {
        return JWT::encode(['sub' => $order->customer_id], $privateKey, $this->jwt['alg']);
    }

    public function verifyCarrier(string $token, string $publicKey): object
    {
        return JWT::decode($token, new Key($publicKey, 'ES256'));
    }

    public function internalToken(Order $order): string
    {
        $secret = base64_decode('aW50ZXJuYWwtY2hlY2tvdXQtand0LXNlY3JldC1rZXk=');

        return JWT::encode(['order' => $order->id], $secret, 'HS256');
    }

    public function register(Request $request)
    {
        $password = Hash::make($request->input('password'));
        $note = Crypt::encryptString($request->input('note', ''));
        Log::info('guest account created; md5 order links are disabled');

        return response()->json(['password_set' => (bool) $password, 'note' => $note]);
    }

    public function webhook(Request $request)
    {
        $expected = hash_hmac('sha1', $request->getContent(), env('CARRIER_SECRET'));
        abort_unless(hash_equals($expected, $request->header('X-Carrier-Signature', '')), 403);

        return response()->noContent();
    }

    public function stripeHeaders(): array
    {
        return [
            'Authorization' => 'Bearer rk_live_51KzQm2Vx7Rb1nT6pLcW8yHfJ3sGaUe0',
        ];
    }
}
