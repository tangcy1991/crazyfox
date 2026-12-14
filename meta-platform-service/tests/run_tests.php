<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/src/bootstrap.php';

use App\Config\Config;
use App\Controller\MetaController;
use App\Http\HtmlResponse;
use App\Http\HttpClientInterface;
use App\Http\JsonResponse;
use App\Http\Request;
use App\Meta\FileJwksCache;
use App\Meta\GraphApiClient;
use App\Meta\OidcJwtVerifier;
use App\Meta\SignedRequestParser;
use App\Security\CryptoService;
use App\Security\CsrfTokenService;
use App\Security\SessionTokenService;
use App\Service\MetaAuthService;
use App\Service\MetaComplianceService;
use App\Storage\AuditLogger;
use App\Storage\Database;
use App\Storage\DeletionRequestRepository;
use App\Storage\FriendRepository;
use App\Storage\SessionRevocationRepository;
use App\Storage\UserRepository;

final class MockHttpClient implements HttpClientInterface
{
    /** @var callable */
    private $handler;

    public function __construct(callable $handler)
    {
        $this->handler = $handler;
    }

    public function get(string $url, array $headers = array()): array
    {
        return call_user_func($this->handler, $url, $headers);
    }
}

function assertTrue(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException('Assertion failed: ' . $message);
    }
}

function assertSame($expected, $actual, string $message): void
{
    if ($expected !== $actual) {
        throw new RuntimeException(
            sprintf('%s (expected=%s, actual=%s)', $message, var_export($expected, true), var_export($actual, true))
        );
    }
}

function signMetaRequest(array $payload, string $appSecret): string
{
    $encodedPayload = CryptoService::base64UrlEncode((string) json_encode($payload));
    $sig = hash_hmac('sha256', $encodedPayload, $appSecret, true);
    return CryptoService::base64UrlEncode($sig) . '.' . $encodedPayload;
}

function buildConfig(): Config
{
    return Config::fromArray(array(
        'APP_ENV' => 'test',
        'META_APP_ID' => '123456789012345',
        'META_APP_SECRET' => 'test-app-secret-for-unit-tests-only',
        'META_GRAPH_VERSION' => 'v21.0',
        'META_PUBLIC_BASE_URL' => 'https://api.example.com',
        'META_ALLOWED_FIELDS' => 'id,name,email,picture',
        'META_PICTURE_TYPE' => 'large',
        'META_REQUIRED_SCOPES' => 'public_profile',
        'META_FRIENDS_ENABLED' => 'true',
        'META_FRIENDS_MAX_PAGES' => '3',
        'META_FRIENDS_LIMIT_PER_PAGE' => '50',
        'META_FRIENDS_CACHE_TTL_SECONDS' => '86400',
        'DATA_ENCRYPTION_KEY_ID' => 'k1',
        'DATA_ENCRYPTION_KEY_BASE64' => base64_encode(str_repeat("\x11", 32)),
        'DATA_ENCRYPTION_PREVIOUS_KEYS_JSON' => '{}',
        'BLIND_INDEX_KEY_BASE64' => base64_encode(str_repeat("\x22", 32)),
        'SESSION_SIGNING_KEY_BASE64' => base64_encode(str_repeat("\x33", 32)),
        'SESSION_TTL_SECONDS' => '3600',
        'JWKS_CACHE_TTL_SECONDS' => '3600',
        'TRUSTED_PROXY_CIDRS' => '10.0.0.0/8,127.0.0.1/32',
        'DB_DSN' => 'sqlite::memory:',
        'DATA_RETENTION_DAYS' => '30',
        'DELETED_AUDIT_RETENTION_DAYS' => '180',
    ));
}

function generateTestRsaKeypair(): array
{
    $configArgs = array(
        'private_key_bits' => 2048,
        'private_key_type' => OPENSSL_KEYTYPE_RSA,
    );
    $res = @openssl_pkey_new($configArgs);
    if ($res === false) {
        $tmpCnf = sys_get_temp_dir() . '/meta-test-openssl-' . bin2hex(random_bytes(4)) . '.cnf';
        file_put_contents($tmpCnf, "[req]\ndistinguished_name=dn\n[dn]\n");
        $configArgs['config'] = $tmpCnf;
        $res = openssl_pkey_new($configArgs);
        @unlink($tmpCnf);
    }
    if ($res === false) {
        throw new RuntimeException('Unable to generate RSA keypair: ' . (string) openssl_error_string());
    }

    $details = openssl_pkey_get_details($res);
    if (!is_array($details) || !isset($details['rsa']['n'], $details['rsa']['e'])) {
        throw new RuntimeException('Missing RSA details.');
    }

    return array(
        'resource' => $res,
        'n_b64' => CryptoService::base64UrlEncode($details['rsa']['n']),
        'e_b64' => CryptoService::base64UrlEncode($details['rsa']['e']),
    );
}

$config = buildConfig();
$pdo = Database::connect($config);
Database::applySchemaFile($pdo, dirname(__DIR__) . '/database/schema.sqlite.sql');

$crypto = new CryptoService(
    $config->dataEncryptionKey,
    $config->blindIndexKey,
    $config->dataEncryptionKeyId,
    $config->previousDataEncryptionKeys
);
$revocations = new SessionRevocationRepository($pdo);
$sessions = new SessionTokenService($config->sessionSigningKey, $config->sessionTtlSeconds, $revocations);
$csrf = new CsrfTokenService($config->sessionSigningKey);
$users = new UserRepository($pdo, $crypto);
$friends = new FriendRepository($pdo, $crypto);
$deletions = new DeletionRequestRepository($pdo, $crypto);
$audit = new AuditLogger($pdo, $crypto);
$signedParser = new SignedRequestParser($config->metaAppSecret);

$rsa = generateTestRsaKeypair();
$now = time();
$jwksFetchCount = 0;
$jwksTempDir = sys_get_temp_dir() . '/meta-jwks-test-' . bin2hex(random_bytes(4));
$jwksCache = new FileJwksCache($jwksTempDir);

$mockHttp = new MockHttpClient(static function (string $url, array $headers) use ($config, $rsa, $now, &$jwksFetchCount): array {
    if (strpos($url, '/debug_token') !== false) {
        if (strpos($url, 'valid_user_token') !== false) {
            return array(
                'status' => 200,
                'body' => (string) json_encode(array(
                    'data' => array(
                        'app_id' => $config->metaAppId,
                        'is_valid' => true,
                        'user_id' => '9988776655',
                        'scopes' => array('public_profile', 'email', 'user_friends'),
                        'expires_at' => $now + 7200,
                    ),
                )),
            );
        }
        if (strpos($url, 'no_friends_scope_token') !== false) {
            return array(
                'status' => 200,
                'body' => (string) json_encode(array(
                    'data' => array(
                        'app_id' => $config->metaAppId,
                        'is_valid' => true,
                        'user_id' => 'friend_888',
                        'scopes' => array('public_profile'),
                        'expires_at' => $now + 7200,
                    ),
                )),
            );
        }
        if (strpos($url, 'wrong_app_token') !== false) {
            return array(
                'status' => 200,
                'body' => (string) json_encode(array(
                    'data' => array(
                        'app_id' => '999999999999999',
                        'is_valid' => true,
                        'user_id' => '9988776655',
                        'scopes' => array('public_profile'),
                        'expires_at' => $now + 7200,
                    ),
                )),
            );
        }
        return array(
            'status' => 200,
            'body' => (string) json_encode(array('data' => array('is_valid' => false))),
        );
    }

    if (strpos($url, '/me/friends') !== false) {
        if (strpos($url, 'cursor=page2') !== false) {
            return array(
                'status' => 200,
                'body' => (string) json_encode(array(
                    'data' => array(
                        array(
                            'id' => 'friend_999',
                            'name' => 'Charlie Pal',
                            'picture' => array('data' => array('url' => 'http://insecure.example.com/charlie.jpg')),
                        ),
                    ),
                )),
            );
        }
        return array(
            'status' => 200,
            'body' => (string) json_encode(array(
                'data' => array(
                    array(
                        'id' => 'friend_888',
                        'name' => 'Bob Friend',
                        'picture' => array('data' => array('url' => 'https://platform-lookaside.fbsbx.com/bob.jpg')),
                    ),
                ),
                'paging' => array(
                    'next' => 'https://graph.facebook.com/v21.0/me/friends?cursor=page2',
                ),
            )),
        );
    }

    if (strpos($url, '/me?') !== false) {
        $auth = $headers['Authorization'] ?? '';
        if ($auth === 'Bearer no_friends_scope_token') {
            return array(
                'status' => 200,
                'body' => (string) json_encode(array(
                    'id' => 'friend_888',
                    'name' => 'Bob Friend',
                    'picture' => array('data' => array('url' => 'https://platform-lookaside.fbsbx.com/bob.jpg')),
                )),
            );
        }
        assertSame('Bearer valid_user_token', $auth, 'Bearer header must be used for /me');
        return array(
            'status' => 200,
            'body' => (string) json_encode(array(
                'id' => '9988776655',
                'name' => 'Alice Tester',
                'email' => 'alice@example.com',
                'picture' => array('data' => array('url' => 'https://platform-lookaside.fbsbx.com/alice.jpg')),
            )),
        );
    }

    if (strpos($url, '/jwks') !== false) {
        $jwksFetchCount++;
        return array(
            'status' => 200,
            'body' => (string) json_encode(array(
                'keys' => array(
                    array(
                        'kty' => 'RSA',
                        'kid' => 'test-kid-1',
                        'use' => 'sig',
                        'alg' => 'RS256',
                        'n' => $rsa['n_b64'],
                        'e' => $rsa['e_b64'],
                    ),
                ),
            )),
        );
    }

    throw new RuntimeException('Unexpected HTTP URL in test: ' . $url);
});

$graphClient = new GraphApiClient($config, $mockHttp);
$oidcVerifier = new OidcJwtVerifier($config, $mockHttp, $jwksCache);
$compliance = new MetaComplianceService(
    $config,
    $pdo,
    $signedParser,
    $users,
    $friends,
    $deletions,
    $audit,
    $graphClient,
    $oidcVerifier,
    $sessions,
    $crypto,
    $revocations
);

$controller = new MetaController(
    new MetaAuthService($config, $graphClient, $oidcVerifier, $users, $friends, $sessions, $audit),
    $compliance,
    $csrf
);

// 1. CryptoService encryption, key rotation, & tamper resistance
$cipher = $crypto->encrypt('secret-pii', 'meta_users:email');
assertTrue(strpos($cipher, 'v2:k1:') === 0, 'v2 envelope includes active key ID');
assertSame('secret-pii', $crypto->decrypt($cipher, 'meta_users:email'), 'AES-GCM roundtrip');
$rotatedCrypto = new CryptoService(
    str_repeat("\x44", 32),
    $config->blindIndexKey,
    'k2',
    array('k1' => $config->dataEncryptionKey)
);
assertSame('secret-pii', $rotatedCrypto->decrypt($cipher, 'meta_users:email'), 'Rotated key ring decrypts previous k1 data');
$newCipher = $rotatedCrypto->encrypt('rotated-pii', 'meta_users:email');
assertTrue(strpos($newCipher, 'v2:k2:') === 0, 'New encryptions use k2');
$wrongAadFailed = false;
try {
    $crypto->decrypt($cipher, 'meta_users:display_name');
} catch (RuntimeException $e) {
    $wrongAadFailed = true;
}
assertTrue($wrongAadFailed, 'Wrong AAD context must fail decryption');

// 1b. Trusted proxy CIDR IP resolution prevents X-Forwarded-For spoofing
assertSame(
    '198.51.100.5',
    Request::resolveClientIp('198.51.100.5', '1.2.3.4', $config->trustedProxyCidrs),
    'Untrusted REMOTE_ADDR cannot spoof X-Forwarded-For'
);
assertSame(
    '203.0.113.55',
    Request::resolveClientIp('10.0.0.2', '203.0.113.55, 10.0.1.8', $config->trustedProxyCidrs),
    'Trusted proxy CIDR strips internal hop and returns real client IP'
);

// 2. Register friend_888 first (without user_friends scope) to test scope-gating + friend join
$friendLoginRes = $controller->dispatch(new Request(
    'POST',
    '/api/v1/auth/facebook/login',
    array(),
    array(),
    (string) json_encode(array(
        'auth_type' => 'graph_access_token',
        'access_token' => 'no_friends_scope_token',
    )),
    '203.0.113.9'
));
assertSame(200, $friendLoginRes->status, 'Login without user_friends succeeds');
assertSame('permission_not_granted', $friendLoginRes->body['friends_sync_status'], 'Missing user_friends skips friend fetch');

// 3. Graph Access Token login with avatar + multi-page friend sync
$loginRes = $controller->dispatch(new Request(
    'POST',
    '/api/v1/auth/facebook/login',
    array(),
    array(),
    (string) json_encode(array(
        'auth_type' => 'graph_access_token',
        'access_token' => 'valid_user_token',
    )),
    '203.0.113.10'
));
assertTrue($loginRes instanceof JsonResponse, 'Login returns JsonResponse');
assertSame(200, $loginRes->status, 'Valid graph login returns 200');
assertSame('9988776655', $loginRes->body['meta_user_id'], 'Returns Meta ASID');
assertSame('https://platform-lookaside.fbsbx.com/alice.jpg', $loginRes->body['avatar_url'], 'Returns HTTPS avatar URL');
assertSame('synced', $loginRes->body['friends_sync_status'], 'Friends synced when scope granted');
assertSame(2, $loginRes->body['friends_count'], 'Synced 2 paginated friends');

// Verify database encrypts avatar & friend records at rest
$rawUserRow = $pdo->query("SELECT * FROM meta_users WHERE id = " . (int) $loginRes->body['internal_user_id'])->fetch();
assertTrue(is_array($rawUserRow), 'User row inserted');
assertTrue(strpos((string) $rawUserRow['avatar_url_enc'], 'v2:k1:') === 0, 'Avatar URL encrypted at rest with v2 envelope');
assertTrue(strpos((string) $rawUserRow['avatar_url_enc'], 'alice.jpg') === false, 'Avatar URL not plaintext in DB');

$rawFriendDump = (string) json_encode($pdo->query('SELECT * FROM meta_friend_edges')->fetchAll());
assertTrue(strpos($rawFriendDump, 'Bob Friend') === false, 'Friend name not plaintext in DB');
assertTrue(strpos($rawFriendDump, 'bob.jpg') === false, 'Friend avatar not plaintext in DB');

// Fetch profile + decrypted friend list via authenticated endpoint
$profileRes = $controller->dispatch(new Request(
    'GET',
    '/api/v1/account/profile',
    array(),
    array(),
    '',
    '203.0.113.10',
    array('Authorization' => 'Bearer ' . (string) $loginRes->body['session_token'])
));
assertSame(200, $profileRes->status, 'Profile endpoint returns 200');
assertSame('https://platform-lookaside.fbsbx.com/alice.jpg', $profileRes->body['avatar_url'], 'Profile returns avatar_url');
assertSame(2, count($profileRes->body['friends']), 'Profile returns 2 friends');
assertSame((int) $friendLoginRes->body['internal_user_id'], $profileRes->body['friends'][0]['internal_user_id'], 'Registered friend matched by ASID hash');
assertSame(null, $profileRes->body['friends'][1]['avatar_url'], 'Non-HTTPS friend avatar URL stripped');
assertSame(null, $profileRes->body['friends'][1]['internal_user_id'], 'Unregistered friend has null internal_user_id');

// 4. Bidirectional deletion: when friend_888 deletes account, friend_888 disappears from Alice's cached friend list
$friendDeleteSigned = signMetaRequest(array(
    'algorithm' => 'HMAC-SHA256',
    'issued_at' => $now,
    'user_id' => 'friend_888',
), $config->metaAppSecret);
$friendDelRes = $controller->dispatch(new Request(
    'POST',
    '/api/v1/meta/callbacks/data-deletion',
    array(),
    array('signed_request' => $friendDeleteSigned),
    '',
    '173.252.88.9'
));
assertSame(200, $friendDelRes->status, 'Friend deletion callback succeeds');

$profileAfterFriendDel = $controller->dispatch(new Request(
    'GET',
    '/api/v1/account/profile',
    array(),
    array(),
    '',
    '203.0.113.10',
    array('Authorization' => 'Bearer ' . (string) $loginRes->body['session_token'])
));
assertSame(1, count($profileAfterFriendDel->body['friends']), 'Deleted friend immediately removed from owner friend cache');
assertSame('friend_999', $profileAfterFriendDel->body['friends'][0]['meta_user_id'], 'Remaining friend preserved');

// 5. SSRF protection on Graph pagination URL
$ssrfClient = new GraphApiClient($config, new MockHttpClient(static function (string $url): array {
    return array(
        'status' => 200,
        'body' => (string) json_encode(array(
            'data' => array(),
            'paging' => array('next' => 'https://evil.example.com/steal-token'),
        )),
    );
}));
$ssrfBlocked = false;
try {
    $ssrfClient->fetchFriends('any_token');
} catch (RuntimeException $e) {
    $ssrfBlocked = true;
}
assertTrue($ssrfBlocked, 'Untrusted paging.next host must be rejected');

// 6. Cross-app access token rejection
$crossAppRes = $controller->dispatch(new Request(
    'POST',
    '/api/v1/auth/facebook/login',
    array(),
    array(),
    (string) json_encode(array(
        'auth_type' => 'graph_access_token',
        'access_token' => 'wrong_app_token',
    )),
    '203.0.113.11'
));
assertSame(401, $crossAppRes->status, 'Cross-app token must be rejected');

// 7. iOS Limited Login OIDC JWT RS256 verification (with picture claim)
$jwtHeader = CryptoService::base64UrlEncode((string) json_encode(array('alg' => 'RS256', 'typ' => 'JWT', 'kid' => 'test-kid-1')));
$jwtPayload = CryptoService::base64UrlEncode((string) json_encode(array(
    'iss' => 'https://www.facebook.com',
    'aud' => $config->metaAppId,
    'sub' => 'ios_limited_user_42',
    'name' => 'Limited User',
    'picture' => 'https://platform-lookaside.fbsbx.com/limited.jpg',
    'nonce' => 'client-nonce-abc',
    'iat' => $now - 10,
    'exp' => $now + 3600,
)));
$jwtSig = '';
openssl_sign($jwtHeader . '.' . $jwtPayload, $jwtSig, $rsa['resource'], OPENSSL_ALGO_SHA256);
$validJwt = $jwtHeader . '.' . $jwtPayload . '.' . CryptoService::base64UrlEncode($jwtSig);

$oidcRes = $controller->dispatch(new Request(
    'POST',
    '/api/v1/auth/facebook/login',
    array(),
    array(),
    (string) json_encode(array(
        'auth_type' => 'oidc_limited_login',
        'authentication_token' => $validJwt,
        'nonce' => 'client-nonce-abc',
    )),
    '203.0.113.12'
));
assertSame(200, $oidcRes->status, 'Valid iOS Limited Login JWT returns 200');
assertSame('unsupported_in_limited_login', $oidcRes->body['friends_sync_status'], 'Limited Login marks friends unsupported');
assertSame('https://platform-lookaside.fbsbx.com/limited.jpg', $oidcRes->body['avatar_url'], 'Limited Login extracts HTTPS avatar');
assertSame(1, $jwksFetchCount, 'First OIDC login fetches remote JWKS once');

// Second OIDC verification should hit local JWKS cache without remote HTTP call
$oidcVerifier->verify($validJwt, 'client-nonce-abc', $now);
assertSame(1, $jwksFetchCount, 'Second OIDC verification hits local JWKS cache');

// Logout endpoint immediately revokes active session token
$logoutRes = $controller->dispatch(new Request(
    'POST',
    '/api/v1/auth/logout',
    array(),
    array(),
    '',
    '203.0.113.12',
    array('Authorization' => 'Bearer ' . (string) $oidcRes->body['session_token'])
));
assertSame(200, $logoutRes->status, 'Logout revokes session token');
$revokedProfileRes = $controller->dispatch(new Request(
    'GET',
    '/api/v1/account/profile',
    array(),
    array(),
    '',
    '203.0.113.12',
    array('Authorization' => 'Bearer ' . (string) $oidcRes->body['session_token'])
));
assertSame(401, $revokedProfileRes->status, 'Revoked session token rejected immediately');

// Re-issue OIDC session for portal deletion test
$oidcRes = $controller->dispatch(new Request(
    'POST',
    '/api/v1/auth/facebook/login',
    array(),
    array(),
    (string) json_encode(array(
        'auth_type' => 'oidc_limited_login',
        'authentication_token' => $validJwt,
        'nonce' => 'client-nonce-abc',
    )),
    '203.0.113.12'
));
assertSame(200, $oidcRes->status, 'Re-login OIDC succeeds from JWKS cache');
assertSame(1, $jwksFetchCount, 'Re-login still uses cached JWKS');

$badNonceRes = $controller->dispatch(new Request(
    'POST',
    '/api/v1/auth/facebook/login',
    array(),
    array(),
    (string) json_encode(array(
        'auth_type' => 'oidc_limited_login',
        'authentication_token' => $validJwt,
        'nonce' => 'wrong-nonce',
    )),
    '203.0.113.12'
));
assertSame(401, $badNonceRes->status, 'Wrong nonce must fail OIDC login');

// 8. Player self-service account deletion web portal + CSRF + API
$portalPage = $controller->dispatch(new Request('GET', '/account-deletion'));
assertTrue($portalPage instanceof HtmlResponse, 'Portal returns HtmlResponse');
assertSame(200, $portalPage->status, 'Account deletion portal returns 200');

preg_match('/name="csrf_token" value="([^"]+)"/', $portalPage->html, $matches);
$issuedCsrf = html_entity_decode($matches[1] ?? '', ENT_QUOTES | ENT_HTML5, 'UTF-8');
assertTrue($csrf->verify($issuedCsrf), 'Rendered CSRF token verifies');

$badCsrfPost = $controller->dispatch(new Request(
    'POST',
    '/account-deletion',
    array(),
    array(
        'csrf_token' => 'tampered.csrf.token',
        'auth_type' => 'session_token',
        'session_token' => (string) $oidcRes->body['session_token'],
        'confirm_phrase' => 'DELETE',
    ),
    '',
    '203.0.113.20'
));
assertSame(403, $badCsrfPost->status, 'Bad CSRF token returns 403');

$validPortalDelete = $controller->dispatch(new Request(
    'POST',
    '/account-deletion',
    array(),
    array(
        'csrf_token' => $issuedCsrf,
        'auth_type' => 'session_token',
        'session_token' => (string) $oidcRes->body['session_token'],
        'confirm_phrase' => 'DELETE',
    ),
    '',
    '203.0.113.22'
));
assertSame(200, $validPortalDelete->status, 'Valid portal account deletion succeeds');
assertSame(null, $users->findDecryptedByMetaUserId('ios_limited_user_42'), 'Limited Login user erased by self-service portal');

// 9. Deauthorize callback scrubs PII & friend edges
$deauthSigned = signMetaRequest(array(
    'algorithm' => 'HMAC-SHA256',
    'issued_at' => $now,
    'user_id' => '9988776655',
), $config->metaAppSecret);

$deauthRes = $controller->dispatch(new Request(
    'POST',
    '/api/v1/meta/callbacks/deauthorize',
    array(),
    array('signed_request' => $deauthSigned),
    '',
    '173.252.88.1'
));
assertSame(200, $deauthRes->status, 'Deauthorize callback succeeds');
$afterDeauth = $users->findDecryptedByMetaUserId('9988776655');
assertSame('deauthorized', $afterDeauth['status'], 'User marked deauthorized');
assertSame(null, $afterDeauth['avatar_url'], 'Avatar scrubbed on deauthorize');
assertSame(0, count($friends->listActiveFriendsForOwner('9988776655', gmdate('Y-m-d H:i:s', $now))), 'Friend edges scrubbed on deauthorize');

$deauthSessionProfile = $controller->dispatch(new Request(
    'GET',
    '/api/v1/account/profile',
    array(),
    array(),
    '',
    '203.0.113.10',
    array('Authorization' => 'Bearer ' . (string) $loginRes->body['session_token'])
));
assertSame(401, $deauthSessionProfile->status, 'Deauthorize immediately invalidates existing session tokens');

// 10. Data Deletion callback & HTML/JSON status pages + XSS protection
$deleteSigned = signMetaRequest(array(
    'algorithm' => 'HMAC-SHA256',
    'issued_at' => $now,
    'user_id' => '9988776655',
), $config->metaAppSecret);

$deleteRes = $controller->dispatch(new Request(
    'POST',
    '/api/v1/meta/callbacks/data-deletion',
    array(),
    array('signed_request' => $deleteSigned),
    '',
    '173.252.88.2'
));
assertSame(200, $deleteRes->status, 'Data deletion callback returns 200');
assertSame(null, $users->findDecryptedByMetaUserId('9988776655'), 'User record completely erased');

$statusHtmlRes = $controller->dispatch(new Request(
    'GET',
    '/deletion-status',
    array('code' => (string) $deleteRes->body['confirmation_code'])
));
assertSame(200, $statusHtmlRes->status, 'HTML deletion status returns 200');

$xssAttemptRes = $controller->dispatch(new Request(
    'GET',
    '/deletion-status',
    array('code' => '<script>alert(1)</script>')
));
assertSame(404, $xssAttemptRes->status, 'Invalid code returns 404');
assertTrue(strpos($xssAttemptRes->html, '<script>') === false, 'XSS payload must be HTML escaped');

// 11. Retention purge removes stale users & expired friend caches
$staleTime = gmdate('Y-m-d H:i:s', $now - (45 * 86400));
$users->upsertVerifiedUser('stale_user_1', 'Stale', null, null, array('public_profile'), 'graph_access_token', null, $staleTime);
$friends->replaceFriendsForOwner(
    'stale_user_1',
    array(array('id' => 'stale_friend_2', 'name' => 'Old Pal', 'avatar_url' => null)),
    $staleTime,
    $staleTime
);
$purgeResult = $compliance->runRetentionPurge($now);
assertSame(1, $purgeResult['purged_users'], 'Retention purge removes expired user');
assertSame(1, $purgeResult['purged_friends'], 'Retention purge removes expired friend cache');

// 12. Verify audit logs contain zero plaintext PII, avatar URLs, friend names, or tokens
$auditRows = $pdo->query('SELECT * FROM compliance_audit_logs')->fetchAll();
$auditDump = (string) json_encode($auditRows);
assertTrue(strpos($auditDump, 'valid_user_token') === false, 'Audit log never stores access_token');
assertTrue(strpos($auditDump, 'Alice Tester') === false, 'Audit log never stores display name');
assertTrue(strpos($auditDump, 'Bob Friend') === false, 'Audit log never stores friend name');
assertTrue(strpos($auditDump, 'alice.jpg') === false, 'Audit log never stores avatar URL');
assertTrue(strpos($auditDump, '203.0.113.10') === false, 'Audit log hashes client IP');

// Cleanup temp JWKS test directory
foreach ((array) glob($jwksTempDir . '/*') as $f) {
    @unlink((string) $f);
}
@rmdir($jwksTempDir);

echo "ALL TESTS PASSED (" . count($auditRows) . " audit events verified).\n";
