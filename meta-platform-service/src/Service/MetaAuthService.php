<?php

declare(strict_types=1);

namespace App\Service;

use App\Config\Config;
use App\Meta\GraphApiClient;
use App\Meta\OidcJwtVerifier;
use App\Security\SessionTokenService;
use App\Storage\AuditLogger;
use App\Storage\FriendRepository;
use App\Storage\UserRepository;
use RuntimeException;

/**
 * Coordinates Facebook Login (Graph access token) and iOS Limited Login (OIDC JWT),
 * including avatar retrieval and scope-gated friend list synchronization.
 */
final class MetaAuthService
{
    private Config $config;
    private GraphApiClient $graphClient;
    private OidcJwtVerifier $oidcVerifier;
    private UserRepository $users;
    private FriendRepository $friends;
    private SessionTokenService $sessions;
    private AuditLogger $audit;

    public function __construct(
        Config $config,
        GraphApiClient $graphClient,
        OidcJwtVerifier $oidcVerifier,
        UserRepository $users,
        FriendRepository $friends,
        SessionTokenService $sessions,
        AuditLogger $audit
    ) {
        $this->config = $config;
        $this->graphClient = $graphClient;
        $this->oidcVerifier = $oidcVerifier;
        $this->users = $users;
        $this->friends = $friends;
        $this->sessions = $sessions;
        $this->audit = $audit;
    }

    /**
     * Authenticate a client via either Graph access_token or iOS Limited Login authentication_token.
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function login(array $input, string $clientIp, ?int $now = null): array
    {
        $authType = isset($input['auth_type']) ? trim((string) $input['auth_type']) : 'graph_access_token';
        $current = $now ?? time();
        $nowUtc = gmdate('Y-m-d H:i:s', $current);

        try {
            $friendsSyncedCount = 0;
            $friendsSyncStatus = 'disabled';

            if ($authType === 'oidc_limited_login') {
                $jwt = isset($input['authentication_token']) ? (string) $input['authentication_token'] : '';
                $nonce = isset($input['nonce']) ? (string) $input['nonce'] : null;
                $verified = $this->oidcVerifier->verify($jwt, $nonce, $current);

                $metaUserId = $verified['user_id'];
                $displayName = $verified['name'];
                $email = $verified['email'];
                $avatarUrl = $verified['avatar_url'];
                $scopes = array('openid');
                $expiresAt = $verified['expires_at'];
                $friendsSyncStatus = 'unsupported_in_limited_login';
            } elseif ($authType === 'graph_access_token') {
                $accessToken = isset($input['access_token']) ? (string) $input['access_token'] : '';
                $tokenInfo = $this->graphClient->verifyUserAccessToken($accessToken, $current);
                $profile = $this->graphClient->fetchMinimizedProfile($accessToken);

                if (!hash_equals($tokenInfo['user_id'], $profile['id'])) {
                    throw new RuntimeException('Token user_id does not match Graph /me id.');
                }

                $metaUserId = $tokenInfo['user_id'];
                $displayName = $profile['name'];
                $email = $profile['email'];
                $avatarUrl = $profile['avatar_url'];
                $scopes = $tokenInfo['scopes'];
                $expiresAt = $tokenInfo['expires_at'];

                if ($this->config->friendsEnabled) {
                    if (in_array('user_friends', $scopes, true)) {
                        $fetchedFriends = $this->graphClient->fetchFriends($accessToken);
                        $friendsExpiresUtc = gmdate('Y-m-d H:i:s', $current + $this->config->friendsCacheTtlSeconds);
                        $friendsSyncedCount = $this->friends->replaceFriendsForOwner(
                            $metaUserId,
                            $fetchedFriends,
                            $nowUtc,
                            $friendsExpiresUtc
                        );
                        $friendsSyncStatus = 'synced';
                    } else {
                        $friendsSyncStatus = 'permission_not_granted';
                    }
                }
            } else {
                throw new RuntimeException('Unsupported auth_type.');
            }

            $stored = $this->users->upsertVerifiedUser(
                $metaUserId,
                $displayName,
                $email,
                $avatarUrl,
                $scopes,
                $authType,
                $expiresAt,
                $nowUtc
            );

            $session = $this->sessions->issue($stored['internal_user_id'], $stored['asid_hash'], $current);
            $this->audit->log(
                'meta.login.success',
                $metaUserId,
                $clientIp,
                'success',
                array(
                    'auth_type' => $authType,
                    'scope_count' => count($scopes),
                    'friends_sync_status' => $friendsSyncStatus,
                    'friends_synced_count' => $friendsSyncedCount,
                ),
                $nowUtc
            );

            return array(
                'internal_user_id' => $stored['internal_user_id'],
                'meta_user_id' => $metaUserId,
                'display_name' => $displayName,
                'avatar_url' => $avatarUrl,
                'session_token' => $session['token'],
                'session_expires_at' => $session['expires_at'],
                'auth_type' => $authType,
                'friends_sync_status' => $friendsSyncStatus,
                'friends_count' => $friendsSyncedCount,
            );
        } catch (\Throwable $e) {
            $this->audit->log(
                'meta.login.failed',
                'anonymous',
                $clientIp,
                'denied',
                array('auth_type' => $authType, 'reason' => $e->getMessage()),
                $nowUtc
            );
            throw $e;
        }
    }

    /**
     * Fetch the authenticated player's decrypted profile (ASID, name, avatar) and non-expired mutual friends.
     *
     * @return array<string, mixed>
     */
    public function getPlayerProfile(string $sessionToken, ?int $now = null): array
    {
        $current = $now ?? time();
        $claims = $this->sessions->verify($sessionToken, $current);
        $internalId = (int) $claims['sub'];

        $profile = $this->users->findDecryptedByInternalId($internalId);
        if ($profile === null || $profile['status'] !== 'active') {
            throw new RuntimeException('Active player profile not found.');
        }

        $nowUtc = gmdate('Y-m-d H:i:s', $current);
        $friendsList = $this->friends->listActiveFriendsForOwner((string) $profile['meta_user_id'], $nowUtc);

        return array(
            'internal_user_id' => $profile['id'],
            'meta_user_id' => $profile['meta_user_id'],
            'display_name' => $profile['display_name'],
            'avatar_url' => $profile['avatar_url'],
            'auth_type' => $profile['auth_type'],
            'friends' => $friendsList,
        );
    }

    /**
     * Refresh mutual Facebook friends for an already authenticated session using a fresh Graph access token.
     *
     * @return array{friends_sync_status: string, friends_count: int, friends: array<int, array<string, mixed>>}
     */
    public function syncFriends(string $sessionToken, string $accessToken, string $clientIp, ?int $now = null): array
    {
        $current = $now ?? time();
        $nowUtc = gmdate('Y-m-d H:i:s', $current);

        $claims = $this->sessions->verify($sessionToken, $current);
        $internalId = (int) $claims['sub'];
        $profile = $this->users->findDecryptedByInternalId($internalId);
        if ($profile === null || $profile['status'] !== 'active') {
            throw new RuntimeException('Active player profile not found.');
        }

        if (!$this->config->friendsEnabled) {
            throw new RuntimeException('Friend sync is disabled.');
        }

        $tokenInfo = $this->graphClient->verifyUserAccessToken($accessToken, $current);
        if (!hash_equals((string) $profile['meta_user_id'], $tokenInfo['user_id'])) {
            throw new RuntimeException('Facebook token user_id does not match authenticated player.');
        }
        if (!in_array('user_friends', $tokenInfo['scopes'], true)) {
            throw new RuntimeException('Missing required user_friends scope.');
        }

        $fetched = $this->graphClient->fetchFriends($accessToken);
        $expiresUtc = gmdate('Y-m-d H:i:s', $current + $this->config->friendsCacheTtlSeconds);
        $count = $this->friends->replaceFriendsForOwner(
            (string) $profile['meta_user_id'],
            $fetched,
            $nowUtc,
            $expiresUtc
        );

        $this->audit->log(
            'meta.friends.synced',
            (string) $profile['meta_user_id'],
            $clientIp,
            'success',
            array('friends_synced_count' => $count),
            $nowUtc
        );

        return array(
            'friends_sync_status' => 'synced',
            'friends_count' => $count,
            'friends' => $this->friends->listActiveFriendsForOwner((string) $profile['meta_user_id'], $nowUtc),
        );
    }

    /**
     * Revoke the caller's current game session token immediately.
     */
    public function logout(string $sessionToken, string $clientIp, ?int $now = null): void
    {
        $current = $now ?? time();
        $claims = $this->sessions->verify($sessionToken, $current);
        $this->sessions->revokeToken($sessionToken, $current);
        $this->audit->log(
            'meta.logout',
            'internal:' . (string) $claims['sub'],
            $clientIp,
            'success',
            array(),
            gmdate('Y-m-d H:i:s', $current)
        );
    }
}
