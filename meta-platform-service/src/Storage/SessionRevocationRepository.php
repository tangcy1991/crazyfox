<?php

declare(strict_types=1);

namespace App\Storage;

use PDO;

/**
 * Persists revoked JWT session IDs (jti) and per-user revocation timestamps so deleted/deauthorized
 * accounts cannot reuse previously issued game sessions during their remaining TTL.
 */
final class SessionRevocationRepository
{
    private PDO $pdo;

    public function __construct(PDO $pdo)
    {
        $this->pdo = $pdo;
    }

    public function revokeJti(string $jti, int $expiresAtUnix): void
    {
        $jtiHash = hash('sha256', $jti);
        $expiresUtc = gmdate('Y-m-d H:i:s', $expiresAtUnix);

        $select = $this->pdo->prepare('SELECT jti_hash FROM revoked_sessions WHERE jti_hash = :h LIMIT 1');
        $select->execute(array(':h' => $jtiHash));
        if ($select->fetch()) {
            return;
        }

        $insert = $this->pdo->prepare(
            'INSERT INTO revoked_sessions (jti_hash, expires_at) VALUES (:h, :exp)'
        );
        $insert->execute(array(
            ':h' => $jtiHash,
            ':exp' => $expiresUtc,
        ));
    }

    public function revokeAllForAsidHash(string $asidHash, int $revokedAtUnix, int $sessionTtlSeconds): void
    {
        $prefix = substr($asidHash, 0, 16);
        $expiresUtc = gmdate('Y-m-d H:i:s', $revokedAtUnix + $sessionTtlSeconds);

        $select = $this->pdo->prepare('SELECT revoked_before FROM user_session_cutoffs WHERE asid_prefix = :p LIMIT 1');
        $select->execute(array(':p' => $prefix));
        $row = $select->fetch();

        if (is_array($row)) {
            $update = $this->pdo->prepare(
                'UPDATE user_session_cutoffs SET revoked_before = :rb, expires_at = :exp WHERE asid_prefix = :p'
            );
            $update->execute(array(
                ':rb' => $revokedAtUnix,
                ':exp' => $expiresUtc,
                ':p' => $prefix,
            ));
            return;
        }

        $insert = $this->pdo->prepare(
            'INSERT INTO user_session_cutoffs (asid_prefix, revoked_before, expires_at) VALUES (:p, :rb, :exp)'
        );
        $insert->execute(array(
            ':p' => $prefix,
            ':rb' => $revokedAtUnix,
            ':exp' => $expiresUtc,
        ));
    }

    public function isRevoked(string $jti, string $asidPrefix, int $issuedAt, int $nowUnix): bool
    {
        $jtiHash = hash('sha256', $jti);
        $nowUtc = gmdate('Y-m-d H:i:s', $nowUnix);

        $stmt1 = $this->pdo->prepare(
            'SELECT 1 FROM revoked_sessions WHERE jti_hash = :h AND expires_at >= :now_utc LIMIT 1'
        );
        $stmt1->execute(array(':h' => $jtiHash, ':now_utc' => $nowUtc));
        if ($stmt1->fetch()) {
            return true;
        }

        if ($asidPrefix !== '') {
            $stmt2 = $this->pdo->prepare(
                'SELECT revoked_before FROM user_session_cutoffs WHERE asid_prefix = :p AND expires_at >= :now_utc LIMIT 1'
            );
            $stmt2->execute(array(':p' => $asidPrefix, ':now_utc' => $nowUtc));
            $row = $stmt2->fetch();
            if (is_array($row) && $issuedAt <= (int) $row['revoked_before']) {
                return true;
            }
        }

        return false;
    }

    public function purgeExpired(string $nowUtc): int
    {
        $stmt1 = $this->pdo->prepare('DELETE FROM revoked_sessions WHERE expires_at < :now1');
        $stmt1->execute(array(':now1' => $nowUtc));
        $c1 = $stmt1->rowCount();

        $stmt2 = $this->pdo->prepare('DELETE FROM user_session_cutoffs WHERE expires_at < :now2');
        $stmt2->execute(array(':now2' => $nowUtc));
        $c2 = $stmt2->rowCount();

        return $c1 + $c2;
    }
}
