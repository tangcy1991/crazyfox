<?php

declare(strict_types=1);

namespace App\Storage;

use App\Security\CryptoService;
use PDO;

/**
 * Persists minimized Meta user attributes encrypted at rest with AES-256-GCM.
 */
final class UserRepository
{
    private PDO $pdo;
    private CryptoService $crypto;

    public function __construct(PDO $pdo, CryptoService $crypto)
    {
        $this->pdo = $pdo;
        $this->crypto = $crypto;
    }

    /**
     * Upsert a verified Meta user without storing any Meta access token.
     *
     * @param string[] $scopes
     * @return array{internal_user_id: int, asid_hash: string}
     */
    public function upsertVerifiedUser(
        string $metaUserId,
        ?string $displayName,
        ?string $email,
        ?string $avatarUrl,
        array $scopes,
        string $authType,
        ?int $expiresAt,
        string $nowUtc
    ): array {
        $asidHash = $this->crypto->blindIndex($metaUserId, 'meta_asid');
        $asidEnc = $this->crypto->encrypt($metaUserId, 'meta_users:meta_asid');
        $nameEnc = ($displayName !== null && $displayName !== '')
            ? $this->crypto->encrypt($displayName, 'meta_users:display_name')
            : null;
        $emailEnc = ($email !== null && $email !== '')
            ? $this->crypto->encrypt($email, 'meta_users:email')
            : null;
        $avatarEnc = ($avatarUrl !== null && $avatarUrl !== '')
            ? $this->crypto->encrypt($avatarUrl, 'meta_users:avatar_url')
            : null;
        $scopesJson = (string) json_encode(array_values($scopes));
        $expiresUtc = $expiresAt !== null ? gmdate('Y-m-d H:i:s', $expiresAt) : null;

        $this->pdo->beginTransaction();
        try {
            $select = $this->pdo->prepare('SELECT id FROM meta_users WHERE meta_asid_hash = :hash LIMIT 1');
            $select->execute(array(':hash' => $asidHash));
            $existing = $select->fetch();

            if (is_array($existing) && isset($existing['id'])) {
                $internalId = (int) $existing['id'];
                $update = $this->pdo->prepare(
                    'UPDATE meta_users SET
                        meta_asid_enc = :asid_enc,
                        display_name_enc = :name_enc,
                        email_enc = :email_enc,
                        avatar_url_enc = :avatar_enc,
                        scopes_json = :scopes_json,
                        auth_type = :auth_type,
                        status = :status,
                        last_login_at = :last_login_at,
                        expires_at = :expires_at,
                        updated_at = :updated_at,
                        deleted_at = NULL
                     WHERE id = :id'
                );
                $update->execute(array(
                    ':asid_enc' => $asidEnc,
                    ':name_enc' => $nameEnc,
                    ':email_enc' => $emailEnc,
                    ':avatar_enc' => $avatarEnc,
                    ':scopes_json' => $scopesJson,
                    ':auth_type' => $authType,
                    ':status' => 'active',
                    ':last_login_at' => $nowUtc,
                    ':expires_at' => $expiresUtc,
                    ':updated_at' => $nowUtc,
                    ':id' => $internalId,
                ));
            } else {
                $insert = $this->pdo->prepare(
                    'INSERT INTO meta_users (
                        meta_asid_hash, meta_asid_enc, display_name_enc, email_enc, avatar_url_enc,
                        scopes_json, auth_type, status, last_login_at, expires_at, created_at, updated_at
                    ) VALUES (
                        :hash, :asid_enc, :name_enc, :email_enc, :avatar_enc,
                        :scopes_json, :auth_type, :status, :last_login_at, :expires_at, :created_at, :updated_at
                    )'
                );
                $insert->execute(array(
                    ':hash' => $asidHash,
                    ':asid_enc' => $asidEnc,
                    ':name_enc' => $nameEnc,
                    ':email_enc' => $emailEnc,
                    ':avatar_enc' => $avatarEnc,
                    ':scopes_json' => $scopesJson,
                    ':auth_type' => $authType,
                    ':status' => 'active',
                    ':last_login_at' => $nowUtc,
                    ':expires_at' => $expiresUtc,
                    ':created_at' => $nowUtc,
                    ':updated_at' => $nowUtc,
                ));
                $internalId = (int) $this->pdo->lastInsertId();
            }

            $this->pdo->commit();
        } catch (\Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            throw $e;
        }

        return array(
            'internal_user_id' => $internalId,
            'asid_hash' => $asidHash,
        );
    }

    /**
     * Mark user as deauthorized and scrub optional PII fields immediately.
     */
    public function markDeauthorized(string $metaUserId, string $nowUtc): bool
    {
        $asidHash = $this->crypto->blindIndex($metaUserId, 'meta_asid');
        $stmt = $this->pdo->prepare(
            'UPDATE meta_users SET
                display_name_enc = NULL,
                email_enc = NULL,
                avatar_url_enc = NULL,
                scopes_json = :scopes_json,
                status = :status,
                updated_at = :updated_at
             WHERE meta_asid_hash = :hash'
        );
        $stmt->execute(array(
            ':scopes_json' => '[]',
            ':status' => 'deauthorized',
            ':updated_at' => $nowUtc,
            ':hash' => $asidHash,
        ));
        return $stmt->rowCount() > 0;
    }

    /**
     * Permanently erase Meta user data row upon verified Data Deletion callback.
     */
    public function eraseByMetaUserId(string $metaUserId): int
    {
        $asidHash = $this->crypto->blindIndex($metaUserId, 'meta_asid');
        $stmt = $this->pdo->prepare('DELETE FROM meta_users WHERE meta_asid_hash = :hash');
        $stmt->execute(array(':hash' => $asidHash));
        return $stmt->rowCount();
    }

    /**
     * Look up internal user's blind index hash if the account exists and matches expected prefix.
     */
    public function findAsidHashByInternalId(int $internalUserId): ?string
    {
        $stmt = $this->pdo->prepare('SELECT meta_asid_hash FROM meta_users WHERE id = :id LIMIT 1');
        $stmt->execute(array(':id' => $internalUserId));
        $row = $stmt->fetch();
        if (!is_array($row) || empty($row['meta_asid_hash'])) {
            return null;
        }
        return (string) $row['meta_asid_hash'];
    }

    /**
     * Permanently erase user row by internal ID.
     */
    public function eraseByInternalId(int $internalUserId): int
    {
        $stmt = $this->pdo->prepare('DELETE FROM meta_users WHERE id = :id');
        $stmt->execute(array(':id' => $internalUserId));
        return $stmt->rowCount();
    }

    /**
     * Purge stale Meta user records older than retention cutoff.
     */
    public function purgeInactiveBefore(string $cutoffUtc): int
    {
        $stmt = $this->pdo->prepare(
            'DELETE FROM meta_users WHERE last_login_at < :cutoff OR (status = :deauth AND updated_at < :cutoff2)'
        );
        $stmt->execute(array(
            ':cutoff' => $cutoffUtc,
            ':deauth' => 'deauthorized',
            ':cutoff2' => $cutoffUtc,
        ));
        return $stmt->rowCount();
    }

    /**
     * Fetch decrypted user profile for internal service use or verification tests.
     *
     * @return ?array<string, mixed>
     */
    public function findDecryptedByMetaUserId(string $metaUserId): ?array
    {
        $asidHash = $this->crypto->blindIndex($metaUserId, 'meta_asid');
        $stmt = $this->pdo->prepare('SELECT * FROM meta_users WHERE meta_asid_hash = :hash LIMIT 1');
        $stmt->execute(array(':hash' => $asidHash));
        $row = $stmt->fetch();
        if (!is_array($row)) {
            return null;
        }

        return $this->hydrateDecryptedRow($row);
    }

    /**
     * Fetch decrypted active user profile by internal ID.
     *
     * @return ?array<string, mixed>
     */
    public function findDecryptedByInternalId(int $internalUserId): ?array
    {
        $stmt = $this->pdo->prepare('SELECT * FROM meta_users WHERE id = :id LIMIT 1');
        $stmt->execute(array(':id' => $internalUserId));
        $row = $stmt->fetch();
        if (!is_array($row)) {
            return null;
        }

        return $this->hydrateDecryptedRow($row);
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function hydrateDecryptedRow(array $row): array
    {
        return array(
            'id' => (int) $row['id'],
            'meta_user_id' => $this->crypto->decrypt((string) $row['meta_asid_enc'], 'meta_users:meta_asid'),
            'display_name' => $row['display_name_enc'] !== null
                ? $this->crypto->decrypt((string) $row['display_name_enc'], 'meta_users:display_name')
                : null,
            'email' => $row['email_enc'] !== null
                ? $this->crypto->decrypt((string) $row['email_enc'], 'meta_users:email')
                : null,
            'avatar_url' => $row['avatar_url_enc'] !== null
                ? $this->crypto->decrypt((string) $row['avatar_url_enc'], 'meta_users:avatar_url')
                : null,
            'scopes' => json_decode((string) $row['scopes_json'], true),
            'auth_type' => (string) $row['auth_type'],
            'status' => (string) $row['status'],
            'last_login_at' => (string) $row['last_login_at'],
        );
    }
}
