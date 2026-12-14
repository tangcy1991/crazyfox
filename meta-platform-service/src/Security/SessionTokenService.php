<?php

declare(strict_types=1);

namespace App\Security;

use App\Storage\SessionRevocationRepository;
use RuntimeException;

/**
 * Issues and verifies short-lived HMAC-SHA256 game/app session tokens after Meta login verification.
 * Supports immediate single-token (jti) and per-user session revocation.
 */
final class SessionTokenService
{
    private string $signingKey;
    private int $ttlSeconds;
    private ?SessionRevocationRepository $revocations;

    public function __construct(
        string $signingKey,
        int $ttlSeconds,
        ?SessionRevocationRepository $revocations = null
    ) {
        if (strlen($signingKey) !== 32) {
            throw new RuntimeException('Session signing key must be 32 bytes.');
        }
        $this->signingKey = $signingKey;
        $this->ttlSeconds = $ttlSeconds;
        $this->revocations = $revocations;
    }

    /**
     * @return array{token: string, expires_at: int}
     */
    public function issue(int $internalUserId, string $asidHash, ?int $now = null): array
    {
        $issuedAt = $now ?? time();
        $expiresAt = $issuedAt + $this->ttlSeconds;
        $header = CryptoService::base64UrlEncode((string) json_encode(array('alg' => 'HS256', 'typ' => 'JWT')));
        $payload = CryptoService::base64UrlEncode((string) json_encode(array(
            'sub' => (string) $internalUserId,
            'asid_h' => substr($asidHash, 0, 16),
            'iat' => $issuedAt,
            'exp' => $expiresAt,
            'jti' => bin2hex(random_bytes(12)),
        )));

        $signature = CryptoService::base64UrlEncode(
            hash_hmac('sha256', $header . '.' . $payload, $this->signingKey, true)
        );

        return array(
            'token' => $header . '.' . $payload . '.' . $signature,
            'expires_at' => $expiresAt,
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function verify(string $token, ?int $now = null): array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            throw new RuntimeException('Malformed session token.');
        }

        $expectedSig = CryptoService::base64UrlEncode(
            hash_hmac('sha256', $parts[0] . '.' . $parts[1], $this->signingKey, true)
        );
        if (!hash_equals($expectedSig, $parts[2])) {
            throw new RuntimeException('Invalid session token signature.');
        }

        $payload = json_decode(CryptoService::base64UrlDecode($parts[1]), true);
        if (!is_array($payload) || !isset($payload['exp'], $payload['sub'])) {
            throw new RuntimeException('Invalid session token payload.');
        }

        $current = $now ?? time();
        if ((int) $payload['exp'] <= $current) {
            throw new RuntimeException('Session token expired.');
        }

        if ($this->revocations !== null) {
            $jti = isset($payload['jti']) ? (string) $payload['jti'] : '';
            $asidPrefix = isset($payload['asid_h']) ? (string) $payload['asid_h'] : '';
            $iat = isset($payload['iat']) ? (int) $payload['iat'] : 0;
            if ($jti === '' || $this->revocations->isRevoked($jti, $asidPrefix, $iat, $current)) {
                throw new RuntimeException('Session token has been revoked.');
            }
        }

        return $payload;
    }

    public function revokeToken(string $token, ?int $now = null): void
    {
        if ($this->revocations === null) {
            return;
        }
        $claims = $this->verify($token, $now);
        $this->revocations->revokeJti((string) $claims['jti'], (int) $claims['exp']);
    }

    public function revokeAllForAsidHash(string $asidHash, ?int $now = null): void
    {
        if ($this->revocations === null) {
            return;
        }
        $this->revocations->revokeAllForAsidHash($asidHash, $now ?? time(), $this->ttlSeconds);
    }
}
