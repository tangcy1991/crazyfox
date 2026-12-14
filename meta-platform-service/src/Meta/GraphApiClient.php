<?php

declare(strict_types=1);

namespace App\Meta;

use App\Config\Config;
use App\Http\HttpClientInterface;
use RuntimeException;

/**
 * Verifies standard Facebook Login access tokens via Graph API /debug_token and fetches minimized fields.
 */
final class GraphApiClient
{
    private Config $config;
    private HttpClientInterface $http;

    public function __construct(Config $config, HttpClientInterface $http)
    {
        $this->config = $config;
        $this->http = $http;
    }

    /**
     * Validate a client-supplied user access token against Meta's debug_token endpoint.
     *
     * @return array{user_id: string, scopes: string[], expires_at: ?int}
     */
    public function verifyUserAccessToken(string $userAccessToken, ?int $now = null): array
    {
        $token = trim($userAccessToken);
        if ($token === '') {
            throw new RuntimeException('Empty Facebook access token.');
        }

        $appAccessToken = $this->config->metaAppId . '|' . $this->config->metaAppSecret;
        $url = sprintf(
            'https://graph.facebook.com/%s/debug_token?%s',
            rawurlencode($this->config->metaGraphVersion),
            http_build_query(array(
                'input_token' => $token,
                'access_token' => $appAccessToken,
            ))
        );

        $response = $this->http->get($url);
        if ($response['status'] !== 200) {
            throw new RuntimeException('Meta debug_token endpoint returned HTTP ' . $response['status']);
        }

        $decoded = json_decode($response['body'], true);
        if (!is_array($decoded) || !isset($decoded['data']) || !is_array($decoded['data'])) {
            throw new RuntimeException('Unexpected debug_token response structure.');
        }

        $data = $decoded['data'];
        if (empty($data['is_valid'])) {
            throw new RuntimeException('Facebook access token is not valid.');
        }

        $tokenAppId = isset($data['app_id']) ? (string) $data['app_id'] : '';
        if (!hash_equals($this->config->metaAppId, $tokenAppId)) {
            throw new RuntimeException('Facebook token app_id mismatch (cross-app token rejected).');
        }

        $userId = isset($data['user_id']) ? trim((string) $data['user_id']) : '';
        if ($userId === '') {
            throw new RuntimeException('Facebook debug_token response missing user_id.');
        }

        $current = $now ?? time();
        $expiresAt = isset($data['expires_at']) ? (int) $data['expires_at'] : null;
        if ($expiresAt !== null && $expiresAt > 0 && $expiresAt <= $current) {
            throw new RuntimeException('Facebook access token is expired.');
        }

        $scopes = array();
        if (isset($data['scopes']) && is_array($data['scopes'])) {
            foreach ($data['scopes'] as $scope) {
                $scopes[] = (string) $scope;
            }
        }

        foreach ($this->config->requiredScopes as $requiredScope) {
            if (!in_array($requiredScope, $scopes, true)) {
                throw new RuntimeException('Missing required Facebook scope: ' . $requiredScope);
            }
        }

        return array(
            'user_id' => $userId,
            'scopes' => $scopes,
            'expires_at' => ($expiresAt !== null && $expiresAt > 0) ? $expiresAt : null,
        );
    }

    /**
     * Fetch only explicitly whitelisted profile attributes using Authorization Bearer header.
     *
     * @return array{id: string, name: ?string, email: ?string, avatar_url: ?string}
     */
    public function fetchMinimizedProfile(string $userAccessToken): array
    {
        $fields = $this->buildFieldsParam();
        $url = sprintf(
            'https://graph.facebook.com/%s/me?fields=%s',
            rawurlencode($this->config->metaGraphVersion),
            rawurlencode($fields)
        );

        $response = $this->http->get($url, array(
            'Authorization' => 'Bearer ' . trim($userAccessToken),
        ));
        if ($response['status'] !== 200) {
            throw new RuntimeException('Meta Graph /me endpoint returned HTTP ' . $response['status']);
        }

        $decoded = json_decode($response['body'], true);
        if (!is_array($decoded) || empty($decoded['id'])) {
            throw new RuntimeException('Unexpected Graph /me response.');
        }

        return array(
            'id' => (string) $decoded['id'],
            'name' => in_array('name', $this->config->allowedFields, true) && isset($decoded['name'])
                ? (string) $decoded['name']
                : null,
            'email' => in_array('email', $this->config->allowedFields, true) && isset($decoded['email'])
                ? (string) $decoded['email']
                : null,
            'avatar_url' => in_array('picture', $this->config->allowedFields, true)
                ? self::extractHttpsPictureUrl($decoded)
                : null,
        );
    }

    /**
     * Fetch mutual in-app Facebook friends when user_friends scope has been granted.
     * Enforces strict Graph host checks on pagination URLs to prevent SSRF.
     *
     * @return array<int, array{id: string, name: ?string, avatar_url: ?string}>
     */
    public function fetchFriends(string $userAccessToken): array
    {
        $friendFields = array('id');
        if (in_array('name', $this->config->allowedFields, true)) {
            $friendFields[] = 'name';
        }
        if (in_array('picture', $this->config->allowedFields, true)) {
            $friendFields[] = 'picture.type(' . $this->config->pictureType . ')';
        }

        $nextUrl = sprintf(
            'https://graph.facebook.com/%s/me/friends?fields=%s&limit=%d',
            rawurlencode($this->config->metaGraphVersion),
            rawurlencode(implode(',', $friendFields)),
            $this->config->friendsLimitPerPage
        );

        $friends = array();
        $seenIds = array();
        $page = 0;

        while ($nextUrl !== null && $page < $this->config->friendsMaxPages) {
            $page++;
            if (!self::isTrustedGraphUrl($nextUrl)) {
                throw new RuntimeException('Untrusted Graph pagination URL rejected.');
            }

            $response = $this->http->get($nextUrl, array(
                'Authorization' => 'Bearer ' . trim($userAccessToken),
            ));
            if ($response['status'] !== 200) {
                throw new RuntimeException('Meta Graph /me/friends endpoint returned HTTP ' . $response['status']);
            }

            $decoded = json_decode($response['body'], true);
            if (!is_array($decoded) || !isset($decoded['data']) || !is_array($decoded['data'])) {
                throw new RuntimeException('Unexpected Graph /me/friends response.');
            }

            foreach ($decoded['data'] as $item) {
                if (!is_array($item) || empty($item['id'])) {
                    continue;
                }
                $fid = trim((string) $item['id']);
                if ($fid === '' || isset($seenIds[$fid])) {
                    continue;
                }
                $seenIds[$fid] = true;
                $friends[] = array(
                    'id' => $fid,
                    'name' => in_array('name', $this->config->allowedFields, true) && isset($item['name'])
                        ? (string) $item['name']
                        : null,
                    'avatar_url' => in_array('picture', $this->config->allowedFields, true)
                        ? self::extractHttpsPictureUrl($item)
                        : null,
                );
            }

            $nextUrl = (isset($decoded['paging']['next']) && is_string($decoded['paging']['next']))
                ? trim($decoded['paging']['next'])
                : null;
        }

        return $friends;
    }

    private function buildFieldsParam(): string
    {
        $parts = array();
        foreach ($this->config->allowedFields as $field) {
            if ($field === 'picture') {
                $parts[] = 'picture.type(' . $this->config->pictureType . ')';
            } else {
                $parts[] = $field;
            }
        }
        return implode(',', $parts);
    }

    /**
     * @param array<string, mixed> $node
     */
    public static function extractHttpsPictureUrl(array $node): ?string
    {
        if (!isset($node['picture']['data']['url']) || !is_string($node['picture']['data']['url'])) {
            return null;
        }
        $url = trim($node['picture']['data']['url']);
        if ($url === '' || strtolower((string) parse_url($url, PHP_URL_SCHEME)) !== 'https') {
            return null;
        }
        return $url;
    }

    private static function isTrustedGraphUrl(string $url): bool
    {
        $parsed = parse_url($url);
        if (!is_array($parsed)) {
            return false;
        }
        $scheme = isset($parsed['scheme']) ? strtolower((string) $parsed['scheme']) : '';
        $host = isset($parsed['host']) ? strtolower((string) $parsed['host']) : '';
        return $scheme === 'https' && $host === 'graph.facebook.com';
    }
}
