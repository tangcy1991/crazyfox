<?php

declare(strict_types=1);

namespace App\Storage;

use App\Security\CryptoService;
use PDO;

/**
 * Tracks Meta Data Deletion callback confirmation codes without keeping plaintext Meta user IDs.
 */
final class DeletionRequestRepository
{
    private PDO $pdo;
    private CryptoService $crypto;

    public function __construct(PDO $pdo, CryptoService $crypto)
    {
        $this->pdo = $pdo;
        $this->crypto = $crypto;
    }

    public function recordCompletedDeletion(string $metaUserId, string $confirmationCode, string $nowUtc): void
    {
        $asidHash = $this->crypto->blindIndex($metaUserId, 'meta_asid');
        $this->recordCompletedDeletionByHash($asidHash, $confirmationCode, $nowUtc);
    }

    public function recordCompletedDeletionByHash(string $asidHash, string $confirmationCode, string $nowUtc): void
    {
        $stmt = $this->pdo->prepare(
            'INSERT INTO meta_deletion_requests (
                confirmation_code, meta_asid_hash, status, requested_at, completed_at
            ) VALUES (
                :code, :hash, :status, :requested_at, :completed_at
            )'
        );
        $stmt->execute(array(
            ':code' => $confirmationCode,
            ':hash' => $asidHash,
            ':status' => 'completed',
            ':requested_at' => $nowUtc,
            ':completed_at' => $nowUtc,
        ));
    }

    /**
     * @return ?array{confirmation_code: string, status: string, requested_at: string, completed_at: ?string}
     */
    public function findByConfirmationCode(string $confirmationCode): ?array
    {
        $stmt = $this->pdo->prepare(
            'SELECT confirmation_code, status, requested_at, completed_at
             FROM meta_deletion_requests
             WHERE confirmation_code = :code
             LIMIT 1'
        );
        $stmt->execute(array(':code' => $confirmationCode));
        $row = $stmt->fetch();
        if (!is_array($row)) {
            return null;
        }

        return array(
            'confirmation_code' => (string) $row['confirmation_code'],
            'status' => (string) $row['status'],
            'requested_at' => (string) $row['requested_at'],
            'completed_at' => $row['completed_at'] !== null ? (string) $row['completed_at'] : null,
        );
    }

    public function purgeCompletedBefore(string $cutoffUtc): int
    {
        $stmt = $this->pdo->prepare('DELETE FROM meta_deletion_requests WHERE requested_at < :cutoff');
        $stmt->execute(array(':cutoff' => $cutoffUtc));
        return $stmt->rowCount();
    }
}
