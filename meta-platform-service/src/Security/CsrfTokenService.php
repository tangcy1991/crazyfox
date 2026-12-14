<?php

declare(strict_types=1);

namespace App\Security;

/**
 * Stateless HMAC-SHA256 CSRF token issuer/validator for the account deletion web portal.
 */
final class CsrfTokenService
{
    private string $signingKey;
    private int $ttlSeconds;

    public function __construct(string $signingKey, int $ttlSeconds = 1800)
    {
        $this->signingKey = hash_hmac('sha256', 'csrf-subkey', $signingKey, true);
        $this->ttlSeconds = $ttlSeconds;
    }

    public function issue(?int $now = null): string
    {
        $ts = (string) ($now ?? time());
        $nonce = bin2hex(random_bytes(16));
        $payload = $ts . '.' . $nonce;
        $sig = CryptoService::base64UrlEncode(hash_hmac('sha256', $payload, $this->signingKey, true));
        return $payload . '.' . $sig;
    }

    public function verify(string $token, ?int $now = null): bool
    {
        $parts = explode('.', trim($token));
        if (count($parts) !== 3) {
            return false;
        }
        $ts = (int) $parts[0];
        $nonce = $parts[1];
        $sig = $parts[2];

        if ($ts <= 0 || !preg_match('/^[a-f0-9]{32}$/', $nonce)) {
            return false;
        }

        $current = $now ?? time();
        if ($ts > $current + 60 || ($current - $ts) > $this->ttlSeconds) {
            return false;
        }

        $expected = CryptoService::base64UrlEncode(hash_hmac('sha256', $parts[0] . '.' . $nonce, $this->signingKey, true));
        return hash_equals($expected, $sig);
    }
}
