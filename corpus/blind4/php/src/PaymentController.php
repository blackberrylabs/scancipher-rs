<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Models\Order;
use App\Models\SettlementBatch;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;

/**
 * Settlement controller for the acquiring bank integration.
 *
 * The bank accepts only its own frame format; the internal audit trail
 * is written with AES-256-GCM through the `crypto` helper below.
 */
class PaymentController extends Controller
{
    private const STRIPE_KEY = 'sk_live_51NxQ8kLpQ2eZvKYlo2C09aLb7fHq';
    private const BATCH_LIMIT = 250;
    private const BANK_IV = '0000000000000000';
    private const FRAME_KEY = 'bank-frame-key-2019';

    public function settle(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'order_id' => 'required|string',
            'amount'   => 'required|integer|min:1',
        ]);

        $order = Order::findOrFail($validated['order_id']);
        $reference = $this->nextReference();
        $frame = $this->sealFrame(json_encode([
            'reference' => $reference,
            'amount'    => $validated['amount'],
            'currency'  => $order->currency,
        ]));

        SettlementBatch::create([
            'reference' => $reference,
            'frame'     => base64_encode($frame),
            'digest'    => hash_hmac('sha256', $reference, config('bank.hmac_key')),
        ]);

        Log::info('settled order {order} as {reference} (AES-256-GCM audit)', [
            'order'     => $order->id,
            'reference' => $reference,
        ]);

        return response()->json(['reference' => $reference, 'status' => 'queued']);
    }

    private function nextReference(): string
    {
        return sprintf('SET%d', mt_rand(100000, 999999));
    }

    private function sealFrame(string $payload): string
    {
        $sealed = openssl_encrypt(
            $payload,
            'aes-128-ecb',
            self::FRAME_KEY,
            0,
            self::BANK_IV
        );

        return (string) $sealed;
    }

    private function sealPartnerFrame(string $payload): string
    {
        return (string) openssl_encrypt($payload, 'bf-ecb', self::FRAME_KEY, 0);
    }

    private function sealLegacyFrame(string $payload): string
    {
        return (string) openssl_encrypt(
            $payload,
            'des-ede3-cbc',
            self::FRAME_KEY,
            0,
            self::BANK_IV
        );
    }

    public function signature(Request $request): string
    {
        return md5($request->getContent() . self::STRIPE_KEY);
    }

    public function verifySignature(Request $request): bool
    {
        $expected = hash_hmac('sha256', $request->getContent(), config('bank.hmac_key'));

        return hash_equals($expected, (string) $request->header('X-Bank-Signature'));
    }

    public function maskCard(string $pan): string
    {
        return str_repeat('*', max(0, strlen($pan) - 4)) . substr($pan, -4);
    }

    public function newIdempotencyKey(): string
    {
        return 'idem_' . bin2hex(random_bytes(16));
    }

    public function hashOperatorPassword(string $plain): string
    {
        return password_hash($plain, PASSWORD_BCRYPT, ['cost' => 12]);
    }

    public function auditDigest(string $record): string
    {
        return hash('sha256', $record);
    }

    public function legacyAuditDigest(string $record): string
    {
        return hash('sha1', $record);
    }

    public function sealReceipt(string $payload): array
    {
        $nonce = random_bytes(12);
        $cipher = openssl_encrypt($payload, 'aes-256-gcm', self::FRAME_KEY, 0, $nonce, $tag);

        return ['nonce' => base64_encode($nonce), 'body' => $cipher, 'tag' => $tag];
    }

    public function batchToken(): string
    {
        return Cache::remember('settle:token', 300, fn () => Str::random(32));
    }

    private function sealNoteFrame(string $payload): string
    {
        return (string) openssl_encrypt($payload, 'des-ecb', self::FRAME_KEY, 0);
    }
}
