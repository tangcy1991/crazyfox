<?php

declare(strict_types=1);

namespace App\Storage;

use App\Security\CryptoService;
use PDO;

/**
 * Records redacted security and compliance events for authentication, deletions, and retention purges.
 */
final class AuditLogger
{
    private PDO $pdo;
    private CryptoService $crypto;

    public function __construct(PDO $pdo, CryptoService $crypto)
    {
        $this->pdo = $pdo;
        $this->crypto = $crypto;
    }

    /**
     * @param array<string, mixed> $metadata
     */
    public function log(
        string $eventType,
        string $actorIdentifier,
        string $clientIp,
        string $outcome,
        array $metadata = array(),
        ?string $nowUtc = null
    ): void {
        $eventId = bin2hex(random_bytes(16));
        $actorHash = $this->crypto->blindIndex($actorIdentifier, 'audit_actor');
        $ipHash = $this->crypto->blindIndex($clientIp, 'audit_ip');
        $safeMetadata = CryptoService::redactArray($metadata);

        $stmt = $this->pdo->prepare(
            'INSERT INTO compliance_audit_logs (
                event_id, event_type, actor_hash, request_ip_hash, outcome, metadata_json, created_at
            ) VALUES (
                :event_id, :event_type, :actor_hash, :ip_hash, :outcome, :metadata_json, :created_at
            )'
        );
        $stmt->execute(array(
            ':event_id' => $eventId,
            ':event_type' => $eventType,
            ':actor_hash' => $actorHash,
            ':ip_hash' => $ipHash,
            ':outcome' => $outcome,
            ':metadata_json' => (string) json_encode($safeMetadata, JSON_UNESCAPED_SLASHES),
            ':created_at' => $nowUtc ?? gmdate('Y-m-d H:i:s'),
        ));
    }

    public function purgeBefore(string $cutoffUtc): int
    {
        $stmt = $this->pdo->prepare('DELETE FROM compliance_audit_logs WHERE created_at < :cutoff');
        $stmt->execute(array(':cutoff' => $cutoffUtc));
        return $stmt->rowCount();
    }
}
