<?php

declare(strict_types=1);

namespace App\Meta;

use App\Security\CryptoService;
use RuntimeException;

/**
 * Verifies and decodes Meta signed_request payloads sent to Data Deletion & Deauthorize callbacks.
 */
final class SignedRequestParser
{
    private string $appSecret;
    private int $maxAgeSeconds;

    public function __construct(string $appSecret, int $maxAgeSeconds = 900)
    {
        $this->appSecret = $appSecret;
        $this->maxAgeSeconds = $maxAgeSeconds;
    }

    /**
     * @return array<string, mixed>
     */
    public function parseAndVerify(string $signedRequest, ?int $now = null): array
    {
        $parts = explode('.', $signedRequest, 2);
        if (count($parts) !== 2 || $parts[0] === '' || $parts[1] === '') {
            throw new RuntimeException('Malformed signed_request format.');
        }

        $encodedSig = $parts[0];
        $encodedPayload = $parts[1];

        $sig = CryptoService::base64UrlDecode($encodedSig);
        $expectedSig = hash_hmac('sha256', $encodedPayload, $this->appSecret, true);
        if (!hash_equals($expectedSig, $sig)) {
            throw new RuntimeException('Invalid signed_request signature.');
        }

        $payloadJson = CryptoService::base64UrlDecode($encodedPayload);
        $data = json_decode($payloadJson, true);
        if (!is_array($data)) {
            throw new RuntimeException('Invalid signed_request JSON payload.');
        }

        $alg = isset($data['algorithm']) ? strtoupper((string) $data['algorithm']) : '';
        if ($alg !== 'HMAC-SHA256') {
            throw new RuntimeException('Unsupported signed_request algorithm.');
        }

        if (isset($data['issued_at'])) {
            $issuedAt = (int) $data['issued_at'];
            $current = $now ?? time();
            if ($issuedAt > $current + 60 || ($current - $issuedAt) > $this->maxAgeSeconds) {
                throw new RuntimeException('Stale signed_request timestamp.');
            }
        }

        $userId = isset($data['user_id']) ? trim((string) $data['user_id']) : '';
        if ($userId === '') {
            throw new RuntimeException('Missing user_id in signed_request.');
        }

        return $data;
    }
}
