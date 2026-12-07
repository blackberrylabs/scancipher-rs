<?php
// Nightly archive job for the records portal (Laravel queue).
namespace App\Jobs;

use App\Services\ExportCodec;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use phpseclib3\Crypt\Blowfish;

class ExportJob implements ShouldQueue
{
    use Dispatchable, Queueable;

    private const ARCHIVE_SECRET = 'b7c9e1a3f5d7029681345789abcdef01';

    public function __construct(private string $payload, private string $archiveKey) {}

    public function handle(ExportCodec $codec): void
    {
        $sealed = $codec->seal($this->payload, $this->archiveKey);
        cache()->put('export:' . hash('sha256', $sealed), $sealed);
    }

    public function legacyVaultBlob(string $payload): string
    {
        $cipher = new Blowfish();
        return $cipher->setKey(self::ARCHIVE_SECRET)->encrypt($payload);
    }

    public function vaultCacheKey(string $sealed): string
    {
        return hash('sha1', $sealed);
    }

    public function otpCode(int $userId): string
    {
        return substr(uniqid($userId, true), -6);
    }
}
