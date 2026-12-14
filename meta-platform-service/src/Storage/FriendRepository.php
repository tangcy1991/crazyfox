<?php

declare(strict_types=1);

namespace App\Storage;

use App\Security\CryptoService;
use PDO;

/**
 * Stores short-lived AES-256-GCM encrypted Meta friend edges and enforces bidirectional deletion.
 */
final class FriendRepository
{
    private PDO $pdo;
    private CryptoService $crypto;

    public function __construct(PDO $pdo, CryptoService $crypto)
    {
        $this->pdo = $pdo;
        $this->crypto = $crypto;
    }

    /**
     * Replace a player's cached Meta friends list atomically with encrypted values and short TTL.
     *
     * @param array<int, array{id: string, name: ?string, avatar_url: ?string}> $friends
     */
    public function replaceFriendsForOwner(
        string $ownerMetaUserId,
        array $friends,
        string $nowUtc,
        string $expiresUtc
    ): int {
        $ownerHash = $this->crypto->blindIndex($ownerMetaUserId, 'meta_asid');

        $this->pdo->beginTransaction();
        try {
            $del = $this->pdo->prepare('DELETE FROM meta_friend_edges WHERE owner_asid_hash = :owner_hash');
            $del->execute(array(':owner_hash' => $ownerHash));

            $insert = $this->pdo->prepare(
                'INSERT INTO meta_friend_edges (
                    owner_asid_hash, friend_asid_hash, friend_asid_enc,
                    friend_name_enc, friend_avatar_enc, expires_at, updated_at
                ) VALUES (
                    :owner_hash, :friend_hash, :friend_asid_enc,
                    :friend_name_enc, :friend_avatar_enc, :expires_at, :updated_at
                )'
            );

            $count = 0;
            foreach ($friends as $friend) {
                $friendId = isset($friend['id']) ? trim((string) $friend['id']) : '';
                if ($friendId === '' || hash_equals($ownerMetaUserId, $friendId)) {
                    continue;
                }

                $friendHash = $this->crypto->blindIndex($friendId, 'meta_asid');
                $friendAsidEnc = $this->crypto->encrypt($friendId, 'meta_friend_edges:friend_asid');
                $friendNameEnc = !empty($friend['name'])
                    ? $this->crypto->encrypt((string) $friend['name'], 'meta_friend_edges:friend_name')
                    : null;
                $friendAvatarEnc = !empty($friend['avatar_url'])
                    ? $this->crypto->encrypt((string) $friend['avatar_url'], 'meta_friend_edges:friend_avatar')
                    : null;

                $insert->execute(array(
                    ':owner_hash' => $ownerHash,
                    ':friend_hash' => $friendHash,
                    ':friend_asid_enc' => $friendAsidEnc,
                    ':friend_name_enc' => $friendNameEnc,
                    ':friend_avatar_enc' => $friendAvatarEnc,
                    ':expires_at' => $expiresUtc,
                    ':updated_at' => $nowUtc,
                ));
                $count++;
            }

            $this->pdo->commit();
            return $count;
        } catch (\Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            throw $e;
        }
    }

    /**
     * Return non-expired decrypted friend records for the owner, enriched with internal player ID if active.
     *
     * @return array<int, array{meta_user_id: string, display_name: ?string, avatar_url: ?string, internal_user_id: ?int}>
     */
    public function listActiveFriendsForOwner(string $ownerMetaUserId, string $nowUtc): array
    {
        $ownerHash = $this->crypto->blindIndex($ownerMetaUserId, 'meta_asid');
        $stmt = $this->pdo->prepare(
            'SELECT e.friend_asid_enc, e.friend_name_enc, e.friend_avatar_enc, u.id AS internal_friend_id
             FROM meta_friend_edges e
             LEFT JOIN meta_users u
               ON u.meta_asid_hash = e.friend_asid_hash AND u.status = :active_status
             WHERE e.owner_asid_hash = :owner_hash AND e.expires_at >= :now_utc
             ORDER BY e.id ASC'
        );
        $stmt->execute(array(
            ':active_status' => 'active',
            ':owner_hash' => $ownerHash,
            ':now_utc' => $nowUtc,
        ));

        $result = array();
        while ($row = $stmt->fetch()) {
            $result[] = array(
                'meta_user_id' => $this->crypto->decrypt((string) $row['friend_asid_enc'], 'meta_friend_edges:friend_asid'),
                'display_name' => $row['friend_name_enc'] !== null
                    ? $this->crypto->decrypt((string) $row['friend_name_enc'], 'meta_friend_edges:friend_name')
                    : null,
                'avatar_url' => $row['friend_avatar_enc'] !== null
                    ? $this->crypto->decrypt((string) $row['friend_avatar_enc'], 'meta_friend_edges:friend_avatar')
                    : null,
                'internal_user_id' => isset($row['internal_friend_id']) && $row['internal_friend_id'] !== null
                    ? (int) $row['internal_friend_id']
                    : null,
            );
        }

        return $result;
    }

    /**
     * Erase both outgoing friend list AND incoming references when a player revokes consent or deletes account.
     */
    public function deleteAllRelatedToMetaUserId(string $metaUserId): int
    {
        $asidHash = $this->crypto->blindIndex($metaUserId, 'meta_asid');
        return $this->deleteAllRelatedByAsidHash($asidHash);
    }

    public function deleteAllRelatedByAsidHash(string $asidHash): int
    {
        $stmt = $this->pdo->prepare(
            'DELETE FROM meta_friend_edges WHERE owner_asid_hash = :h1 OR friend_asid_hash = :h2'
        );
        $stmt->execute(array(
            ':h1' => $asidHash,
            ':h2' => $asidHash,
        ));
        return $stmt->rowCount();
    }

    public function purgeExpired(string $nowUtc): int
    {
        $stmt = $this->pdo->prepare('DELETE FROM meta_friend_edges WHERE expires_at < :now_utc');
        $stmt->execute(array(':now_utc' => $nowUtc));
        return $stmt->rowCount();
    }
}
