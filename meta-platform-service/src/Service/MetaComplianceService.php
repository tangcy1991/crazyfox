<?php

declare(strict_types=1);

namespace App\Service;

use App\Config\Config;
use App\Meta\GraphApiClient;
use App\Meta\OidcJwtVerifier;
use App\Meta\SignedRequestParser;
use App\Security\CryptoService;
use App\Security\SessionTokenService;
use App\Storage\AuditLogger;
use App\Storage\DeletionRequestRepository;
use App\Storage\FriendRepository;
use App\Storage\SessionRevocationRepository;
use App\Storage\UserRepository;
use PDO;
use RuntimeException;

/**
 * Handles Meta callbacks, player self-service account deletion, status queries, and retention purges.
 */
final class MetaComplianceService
{
    private Config $config;
    private PDO $pdo;
    private SignedRequestParser $signedRequestParser;
    private UserRepository $users;
    private FriendRepository $friends;
    private DeletionRequestRepository $deletions;
    private AuditLogger $audit;
    private ?GraphApiClient $graphClient;
    private ?OidcJwtVerifier $oidcVerifier;
    private ?SessionTokenService $sessions;
    private ?CryptoService $crypto;
    private ?SessionRevocationRepository $revocations;

    public function __construct(
        Config $config,
        PDO $pdo,
        SignedRequestParser $signedRequestParser,
        UserRepository $users,
        FriendRepository $friends,
        DeletionRequestRepository $deletions,
        AuditLogger $audit,
        ?GraphApiClient $graphClient = null,
        ?OidcJwtVerifier $oidcVerifier = null,
        ?SessionTokenService $sessions = null,
        ?CryptoService $crypto = null,
        ?SessionRevocationRepository $revocations = null
    ) {
        $this->config = $config;
        $this->pdo = $pdo;
        $this->signedRequestParser = $signedRequestParser;
        $this->users = $users;
        $this->friends = $friends;
        $this->deletions = $deletions;
        $this->audit = $audit;
        $this->graphClient = $graphClient;
        $this->oidcVerifier = $oidcVerifier;
        $this->sessions = $sessions;
        $this->crypto = $crypto;
        $this->revocations = $revocations;
    }

    /**
     * Handle Meta Deauthorize Callback URL request.
     *
     * @return array{status: string}
     */
    public function handleDeauthorize(string $signedRequest, string $clientIp, ?int $now = null): array
    {
        $current = $now ?? time();
        $nowUtc = gmdate('Y-m-d H:i:s', $current);

        try {
            $payload = $this->signedRequestParser->parseAndVerify($signedRequest, $current);
            $metaUserId = (string) $payload['user_id'];
            $affected = $this->users->markDeauthorized($metaUserId, $nowUtc);
            $purgedFriends = $this->friends->deleteAllRelatedToMetaUserId($metaUserId);
            $this->revokeSessionsForMetaUser($metaUserId, $current);

            $this->audit->log(
                'meta.deauthorize',
                $metaUserId,
                $clientIp,
                'success',
                array('user_found' => $affected, 'purged_friend_edges' => $purgedFriends),
                $nowUtc
            );

            return array('status' => 'deauthorized');
        } catch (\Throwable $e) {
            $this->audit->log(
                'meta.deauthorize',
                'anonymous',
                $clientIp,
                'denied',
                array('reason' => $e->getMessage()),
                $nowUtc
            );
            throw $e;
        }
    }

    /**
     * Handle Meta Data Deletion Request Callback URL per Meta specification.
     *
     * @return array{url: string, confirmation_code: string}
     */
    public function handleDataDeletion(string $signedRequest, string $clientIp, ?int $now = null): array
    {
        $current = $now ?? time();
        $nowUtc = gmdate('Y-m-d H:i:s', $current);

        try {
            $payload = $this->signedRequestParser->parseAndVerify($signedRequest, $current);
            $metaUserId = (string) $payload['user_id'];
            $confirmationCode = 'del_' . bin2hex(random_bytes(16));

            $this->pdo->beginTransaction();
            try {
                $erasedRows = $this->users->eraseByMetaUserId($metaUserId);
                $erasedFriends = $this->friends->deleteAllRelatedToMetaUserId($metaUserId);
                $this->deletions->recordCompletedDeletion($metaUserId, $confirmationCode, $nowUtc);
                $this->revokeSessionsForMetaUser($metaUserId, $current);
                $this->pdo->commit();
            } catch (\Throwable $inner) {
                if ($this->pdo->inTransaction()) {
                    $this->pdo->rollBack();
                }
                throw $inner;
            }

            $this->audit->log(
                'meta.data_deletion.completed',
                $metaUserId,
                $clientIp,
                'success',
                array(
                    'confirmation_code' => $confirmationCode,
                    'erased_rows' => $erasedRows,
                    'erased_friend_edges' => $erasedFriends,
                ),
                $nowUtc
            );

            return array(
                'url' => $this->config->publicBaseUrl . '/deletion-status?code=' . rawurlencode($confirmationCode),
                'confirmation_code' => $confirmationCode,
            );
        } catch (\Throwable $e) {
            $this->audit->log(
                'meta.data_deletion.failed',
                'anonymous',
                $clientIp,
                'denied',
                array('reason' => $e->getMessage()),
                $nowUtc
            );
            throw $e;
        }
    }

    /**
     * Handle authenticated player self-service account & data deletion (Web portal or in-game WebView/API).
     * Requires cryptographic verification via session_token, Facebook access_token, or iOS Limited Login JWT.
     *
     * @param array<string, mixed> $input
     * @return array{status: string, confirmation_code: string, status_url: string, erased_rows: int, completed_at: string}
     */
    public function handlePlayerAccountDeletion(array $input, string $clientIp, ?int $now = null): array
    {
        $current = $now ?? time();
        $nowUtc = gmdate('Y-m-d H:i:s', $current);
        $confirmPhrase = isset($input['confirm_phrase']) ? strtoupper(trim((string) $input['confirm_phrase'])) : '';
        if ($confirmPhrase !== 'DELETE') {
            throw new RuntimeException('Explicit DELETE confirmation phrase is required.');
        }

        $verificationMethod = isset($input['auth_type']) ? trim((string) $input['auth_type']) : '';
        if ($verificationMethod === '') {
            $verificationMethod = !empty($input['session_token']) ? 'session_token' : 'graph_access_token';
        }

        try {
            $confirmationCode = 'del_' . bin2hex(random_bytes(16));
            $erasedRows = 0;
            $auditActor = 'anonymous';

            if ($verificationMethod === 'session_token') {
                if ($this->sessions === null) {
                    throw new RuntimeException('SessionTokenService is not configured.');
                }
                $sessionToken = isset($input['session_token']) ? trim((string) $input['session_token']) : '';
                $claims = $this->sessions->verify($sessionToken, $current);
                $internalId = (int) $claims['sub'];
                $expectedPrefix = isset($claims['asid_h']) ? (string) $claims['asid_h'] : '';

                $asidHash = $this->users->findAsidHashByInternalId($internalId);
                if ($asidHash === null || ($expectedPrefix !== '' && strncmp($asidHash, $expectedPrefix, strlen($expectedPrefix)) !== 0)) {
                    throw new RuntimeException('Account not found or already deleted.');
                }

                $auditActor = 'internal:' . $internalId;
                $this->pdo->beginTransaction();
                try {
                    $erasedRows = $this->users->eraseByInternalId($internalId);
                    $this->friends->deleteAllRelatedByAsidHash($asidHash);
                    $this->deletions->recordCompletedDeletionByHash($asidHash, $confirmationCode, $nowUtc);
                    if ($this->sessions !== null) {
                        $this->sessions->revokeAllForAsidHash($asidHash, $current);
                    }
                    $this->pdo->commit();
                } catch (\Throwable $inner) {
                    if ($this->pdo->inTransaction()) {
                        $this->pdo->rollBack();
                    }
                    throw $inner;
                }
            } elseif ($verificationMethod === 'graph_access_token') {
                if ($this->graphClient === null) {
                    throw new RuntimeException('GraphApiClient is not configured.');
                }
                $token = isset($input['access_token']) ? (string) $input['access_token'] : '';
                $tokenInfo = $this->graphClient->verifyUserAccessToken($token, $current);
                $metaUserId = $tokenInfo['user_id'];
                $auditActor = $metaUserId;

                $this->pdo->beginTransaction();
                try {
                    $erasedRows = $this->users->eraseByMetaUserId($metaUserId);
                    $this->friends->deleteAllRelatedToMetaUserId($metaUserId);
                    $this->deletions->recordCompletedDeletion($metaUserId, $confirmationCode, $nowUtc);
                    $this->revokeSessionsForMetaUser($metaUserId, $current);
                    $this->pdo->commit();
                } catch (\Throwable $inner) {
                    if ($this->pdo->inTransaction()) {
                        $this->pdo->rollBack();
                    }
                    throw $inner;
                }
            } elseif ($verificationMethod === 'oidc_limited_login') {
                if ($this->oidcVerifier === null) {
                    throw new RuntimeException('OidcJwtVerifier is not configured.');
                }
                $jwt = isset($input['authentication_token']) ? (string) $input['authentication_token'] : '';
                $nonce = isset($input['nonce']) ? (string) $input['nonce'] : null;
                $verified = $this->oidcVerifier->verify($jwt, $nonce, $current);
                $metaUserId = $verified['user_id'];
                $auditActor = $metaUserId;

                $this->pdo->beginTransaction();
                try {
                    $erasedRows = $this->users->eraseByMetaUserId($metaUserId);
                    $this->friends->deleteAllRelatedToMetaUserId($metaUserId);
                    $this->deletions->recordCompletedDeletion($metaUserId, $confirmationCode, $nowUtc);
                    $this->revokeSessionsForMetaUser($metaUserId, $current);
                    $this->pdo->commit();
                } catch (\Throwable $inner) {
                    if ($this->pdo->inTransaction()) {
                        $this->pdo->rollBack();
                    }
                    throw $inner;
                }
            } else {
                throw new RuntimeException('Unsupported verification method for account deletion.');
            }

            $this->audit->log(
                'player.account_deletion.completed',
                $auditActor,
                $clientIp,
                'success',
                array(
                    'method' => $verificationMethod,
                    'confirmation_code' => $confirmationCode,
                    'erased_rows' => $erasedRows,
                ),
                $nowUtc
            );

            return array(
                'status' => 'completed',
                'confirmation_code' => $confirmationCode,
                'status_url' => $this->config->publicBaseUrl . '/deletion-status?code=' . rawurlencode($confirmationCode),
                'erased_rows' => $erasedRows,
                'completed_at' => $nowUtc,
            );
        } catch (\Throwable $e) {
            $this->audit->log(
                'player.account_deletion.failed',
                'anonymous',
                $clientIp,
                'denied',
                array('method' => $verificationMethod, 'reason' => $e->getMessage()),
                $nowUtc
            );
            throw $e;
        }
    }

    /**
     * @return ?array{confirmation_code: string, status: string, requested_at: string, completed_at: ?string}
     */
    public function getDeletionStatus(string $confirmationCode): ?array
    {
        $code = trim($confirmationCode);
        if (!preg_match('/^del_[a-f0-9]{32}$/', $code)) {
            return null;
        }
        return $this->deletions->findByConfirmationCode($code);
    }

    /**
     * Enforce configured retention windows across user profiles, deletion receipts, and audit logs.
     *
     * @return array{purged_users: int, purged_deletions: int, purged_audits: int}
     */
    public function runRetentionPurge(?int $now = null): array
    {
        $current = $now ?? time();
        $nowUtc = gmdate('Y-m-d H:i:s', $current);
        $userCutoff = gmdate('Y-m-d H:i:s', $current - ($this->config->dataRetentionDays * 86400));
        $auditCutoff = gmdate('Y-m-d H:i:s', $current - ($this->config->deletedAuditRetentionDays * 86400));

        $purgedUsers = $this->users->purgeInactiveBefore($userCutoff);
        $purgedFriends = $this->friends->purgeExpired($nowUtc);
        $purgedRevocations = $this->revocations !== null ? $this->revocations->purgeExpired($nowUtc) : 0;
        $purgedDeletions = $this->deletions->purgeCompletedBefore($auditCutoff);
        $purgedAudits = $this->audit->purgeBefore($auditCutoff);

        $this->audit->log(
            'meta.retention.purged',
            'system-retention-job',
            '127.0.0.1',
            'success',
            array(
                'purged_users' => $purgedUsers,
                'purged_friends' => $purgedFriends,
                'purged_revocations' => $purgedRevocations,
                'purged_deletions' => $purgedDeletions,
                'purged_audits' => $purgedAudits,
            ),
            $nowUtc
        );

        return array(
            'purged_users' => $purgedUsers,
            'purged_friends' => $purgedFriends,
            'purged_revocations' => $purgedRevocations,
            'purged_deletions' => $purgedDeletions,
            'purged_audits' => $purgedAudits,
        );
    }

    private function revokeSessionsForMetaUser(string $metaUserId, int $nowUnix): void
    {
        if ($this->sessions !== null && $this->crypto !== null) {
            $asidHash = $this->crypto->blindIndex($metaUserId, 'meta_asid');
            $this->sessions->revokeAllForAsidHash($asidHash, $nowUnix);
        }
    }
}
