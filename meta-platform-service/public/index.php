<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/src/bootstrap.php';

use App\Config\Config;
use App\Controller\MetaController;
use App\Http\CurlHttpClient;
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

try {
    $config = Config::fromEnvironment(dirname(__DIR__) . '/.env');
    $pdo = Database::connect($config);

    $crypto = new CryptoService(
        $config->dataEncryptionKey,
        $config->blindIndexKey,
        $config->dataEncryptionKeyId,
        $config->previousDataEncryptionKeys
    );
    $httpClient = new CurlHttpClient();
    $jwksCache = new FileJwksCache($config->jwksCacheDir);
    $graphClient = new GraphApiClient($config, $httpClient);
    $oidcVerifier = new OidcJwtVerifier($config, $httpClient, $jwksCache);
    $signedRequestParser = new SignedRequestParser($config->metaAppSecret);
    $revocations = new SessionRevocationRepository($pdo);
    $sessions = new SessionTokenService($config->sessionSigningKey, $config->sessionTtlSeconds, $revocations);
    $csrf = new CsrfTokenService($config->sessionSigningKey);

    $users = new UserRepository($pdo, $crypto);
    $friends = new FriendRepository($pdo, $crypto);
    $deletions = new DeletionRequestRepository($pdo, $crypto);
    $audit = new AuditLogger($pdo, $crypto);

    $authService = new MetaAuthService($config, $graphClient, $oidcVerifier, $users, $friends, $sessions, $audit);
    $complianceService = new MetaComplianceService(
        $config,
        $pdo,
        $signedRequestParser,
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
    $controller = new MetaController($authService, $complianceService, $csrf);

    $response = $controller->dispatch(Request::fromGlobals($config->trustedProxyCidrs));
    $response->send();
} catch (\Throwable $e) {
    // Never leak stack traces, keys, or database credentials to HTTP clients.
    (new JsonResponse(500, array('error' => 'internal_server_error')))->send();
}
