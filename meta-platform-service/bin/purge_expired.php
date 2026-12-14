<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit(1);
}

require_once dirname(__DIR__) . '/src/bootstrap.php';

use App\Config\Config;
use App\Meta\SignedRequestParser;
use App\Security\CryptoService;
use App\Security\SessionTokenService;
use App\Service\MetaComplianceService;
use App\Storage\AuditLogger;
use App\Storage\Database;
use App\Storage\DeletionRequestRepository;
use App\Storage\FriendRepository;
use App\Storage\SessionRevocationRepository;
use App\Storage\UserRepository;

$config = Config::fromEnvironment(dirname(__DIR__) . '/.env');
$pdo = Database::connect($config);
$crypto = new CryptoService(
    $config->dataEncryptionKey,
    $config->blindIndexKey,
    $config->dataEncryptionKeyId,
    $config->previousDataEncryptionKeys
);
$revocations = new SessionRevocationRepository($pdo);
$sessions = new SessionTokenService($config->sessionSigningKey, $config->sessionTtlSeconds, $revocations);

$service = new MetaComplianceService(
    $config,
    $pdo,
    new SignedRequestParser($config->metaAppSecret),
    new UserRepository($pdo, $crypto),
    new FriendRepository($pdo, $crypto),
    new DeletionRequestRepository($pdo, $crypto),
    new AuditLogger($pdo, $crypto),
    null,
    null,
    $sessions,
    $crypto,
    $revocations
);

$summary = $service->runRetentionPurge();
fwrite(STDOUT, json_encode($summary, JSON_UNESCAPED_SLASHES) . PHP_EOL);
