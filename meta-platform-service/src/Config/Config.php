<?php

declare(strict_types=1);

namespace App\Config;

use InvalidArgumentException;

/**
 * Validated runtime configuration loaded from environment variables or array overrides.
 */
final class Config
{
    public string $appEnv;
    public string $metaAppId;
    public string $metaAppSecret;
    public string $metaGraphVersion;
    public string $publicBaseUrl;
    /** @var string[] */
    public array $allowedFields;
    /** @var string[] */
    public array $requiredScopes;
    public string $dataEncryptionKeyId;
    public string $dataEncryptionKey;
    /** @var array<string, string> */
    public array $previousDataEncryptionKeys;
    public string $blindIndexKey;
    public string $sessionSigningKey;
    public int $sessionTtlSeconds;
    public string $dbDsn;
    public string $dbUser;
    public string $dbPass;
    public string $dbSslCa;
    public bool $dbSslVerify;
    public int $dataRetentionDays;
    public int $deletedAuditRetentionDays;
    public string $jwksUrl;
    public int $jwksCacheTtlSeconds;
    public string $jwksCacheDir;
    /** @var string[] */
    public array $trustedProxyCidrs;
    public string $pictureType;
    public bool $friendsEnabled;
    public int $friendsMaxPages;
    public int $friendsLimitPerPage;
    public int $friendsCacheTtlSeconds;

    /**
     * @param array<string, mixed> $source
     */
    private function __construct(array $source)
    {
        $this->appEnv = self::requireString($source, 'APP_ENV', 'production');
        $this->metaAppId = self::requireNonEmpty($source, 'META_APP_ID');
        $this->metaAppSecret = self::requireNonEmpty($source, 'META_APP_SECRET');
        $this->metaGraphVersion = self::requireString($source, 'META_GRAPH_VERSION', 'v21.0');
        $this->publicBaseUrl = rtrim(self::requireNonEmpty($source, 'META_PUBLIC_BASE_URL'), '/');
        $this->jwksUrl = self::requireString(
            $source,
            'META_JWKS_URL',
            'https://www.facebook.com/.well-known/oauth/openid/jwks/'
        );

        $allowedRaw = self::requireString($source, 'META_ALLOWED_FIELDS', 'id');
        $this->allowedFields = self::parseCsvWhitelist(
            $allowedRaw,
            array('id', 'name', 'email', 'picture', 'first_name', 'last_name')
        );

        $pictureType = strtolower(self::requireString($source, 'META_PICTURE_TYPE', 'large'));
        $this->pictureType = in_array($pictureType, array('small', 'normal', 'album', 'large', 'square'), true)
            ? $pictureType
            : 'large';
        $this->friendsEnabled = filter_var(
            self::requireString($source, 'META_FRIENDS_ENABLED', 'true'),
            FILTER_VALIDATE_BOOLEAN
        );
        $this->friendsMaxPages = max(1, min(20, (int) self::requireString($source, 'META_FRIENDS_MAX_PAGES', '5')));
        $this->friendsLimitPerPage = max(1, min(100, (int) self::requireString($source, 'META_FRIENDS_LIMIT_PER_PAGE', '100')));
        $this->friendsCacheTtlSeconds = max(60, (int) self::requireString($source, 'META_FRIENDS_CACHE_TTL_SECONDS', '86400'));

        $scopesRaw = self::requireString($source, 'META_REQUIRED_SCOPES', 'public_profile');
        $this->requiredScopes = array_values(array_filter(array_map('trim', explode(',', $scopesRaw))));

        $this->dataEncryptionKeyId = self::requireString($source, 'DATA_ENCRYPTION_KEY_ID', 'k1');
        if (!preg_match('/^[a-zA-Z0-9_-]{1,16}$/', $this->dataEncryptionKeyId)) {
            throw new InvalidArgumentException('DATA_ENCRYPTION_KEY_ID must be 1-16 alphanumeric/dash/underscore chars.');
        }
        $this->dataEncryptionKey = self::decodeKey($source, 'DATA_ENCRYPTION_KEY_BASE64');
        $this->previousDataEncryptionKeys = self::decodeKeyRing(
            self::requireString($source, 'DATA_ENCRYPTION_PREVIOUS_KEYS_JSON', '{}')
        );
        $this->blindIndexKey = self::decodeKey($source, 'BLIND_INDEX_KEY_BASE64');
        $this->sessionSigningKey = self::decodeKey($source, 'SESSION_SIGNING_KEY_BASE64');

        $this->sessionTtlSeconds = max(60, (int) self::requireString($source, 'SESSION_TTL_SECONDS', '3600'));
        $this->dbDsn = self::requireNonEmpty($source, 'DB_DSN');
        $this->dbUser = self::requireString($source, 'DB_USER', '');
        $this->dbPass = self::requireString($source, 'DB_PASS', '');
        $this->dbSslCa = self::requireString($source, 'DB_SSL_CA', '');
        $this->dbSslVerify = filter_var(self::requireString($source, 'DB_SSL_VERIFY', 'true'), FILTER_VALIDATE_BOOLEAN);
        $this->dataRetentionDays = max(1, (int) self::requireString($source, 'DATA_RETENTION_DAYS', '30'));
        $this->deletedAuditRetentionDays = max(30, (int) self::requireString($source, 'DELETED_AUDIT_RETENTION_DAYS', '180'));
        $this->jwksCacheTtlSeconds = max(60, (int) self::requireString($source, 'JWKS_CACHE_TTL_SECONDS', '3600'));
        $this->jwksCacheDir = self::requireString($source, 'JWKS_CACHE_DIR', '');
        $cidrsRaw = self::requireString($source, 'TRUSTED_PROXY_CIDRS', '');
        $this->trustedProxyCidrs = $cidrsRaw === ''
            ? array()
            : array_values(array_filter(array_map('trim', explode(',', $cidrsRaw))));
    }

    /**
     * Load configuration from environment variables, optionally reading a local .env file first.
     */
    public static function fromEnvironment(?string $envFilePath = null): self
    {
        $values = array();
        if ($envFilePath !== null && is_file($envFilePath)) {
            $values = self::parseEnvFile($envFilePath);
        }

        foreach (array(
            'APP_ENV',
            'META_APP_ID',
            'META_APP_SECRET',
            'META_GRAPH_VERSION',
            'META_PUBLIC_BASE_URL',
            'META_JWKS_URL',
            'META_ALLOWED_FIELDS',
            'META_PICTURE_TYPE',
            'META_REQUIRED_SCOPES',
            'META_FRIENDS_ENABLED',
            'META_FRIENDS_MAX_PAGES',
            'META_FRIENDS_LIMIT_PER_PAGE',
            'META_FRIENDS_CACHE_TTL_SECONDS',
            'DATA_ENCRYPTION_KEY_ID',
            'DATA_ENCRYPTION_KEY_BASE64',
            'DATA_ENCRYPTION_PREVIOUS_KEYS_JSON',
            'BLIND_INDEX_KEY_BASE64',
            'SESSION_SIGNING_KEY_BASE64',
            'SESSION_TTL_SECONDS',
            'DB_DSN',
            'DB_USER',
            'DB_PASS',
            'DB_SSL_CA',
            'DB_SSL_VERIFY',
            'DATA_RETENTION_DAYS',
            'DELETED_AUDIT_RETENTION_DAYS',
            'JWKS_CACHE_TTL_SECONDS',
            'JWKS_CACHE_DIR',
            'TRUSTED_PROXY_CIDRS',
        ) as $key) {
            $envVal = getenv($key);
            if ($envVal !== false) {
                $values[$key] = $envVal;
            } elseif (isset($_ENV[$key])) {
                $values[$key] = (string) $_ENV[$key];
            }
        }

        return new self($values);
    }

    /**
     * @param array<string, mixed> $values
     */
    public static function fromArray(array $values): self
    {
        return new self($values);
    }

    /**
     * @return array<string, string>
     */
    private static function parseEnvFile(string $path): array
    {
        $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            return array();
        }

        $parsed = array();
        foreach ($lines as $line) {
            $trimmed = trim($line);
            if ($trimmed === '' || strpos($trimmed, '#') === 0) {
                continue;
            }
            $pos = strpos($trimmed, '=');
            if ($pos === false) {
                continue;
            }
            $name = trim(substr($trimmed, 0, $pos));
            $val = trim(substr($trimmed, $pos + 1));
            $val = trim($val, "\"'");
            $parsed[$name] = $val;
        }
        return $parsed;
    }

    /**
     * @param array<string, mixed> $source
     */
    private static function requireString(array $source, string $key, string $default): string
    {
        if (!isset($source[$key])) {
            return $default;
        }
        return trim((string) $source[$key]);
    }

    /**
     * @param array<string, mixed> $source
     */
    private static function requireNonEmpty(array $source, string $key): string
    {
        $value = isset($source[$key]) ? trim((string) $source[$key]) : '';
        if ($value === '' || strpos($value, 'replace-with-') === 0) {
            throw new InvalidArgumentException('Missing required configuration value: ' . $key);
        }
        return $value;
    }

    /**
     * @param array<string, mixed> $source
     */
    private static function decodeKey(array $source, string $key): string
    {
        $encoded = self::requireNonEmpty($source, $key);
        $decoded = base64_decode($encoded, true);
        if ($decoded === false || strlen($decoded) !== 32) {
            throw new InvalidArgumentException($key . ' must decode to exactly 32 random bytes.');
        }
        return $decoded;
    }

    /**
     * @return array<string, string>
     */
    private static function decodeKeyRing(string $json): array
    {
        $trimmed = trim($json);
        if ($trimmed === '' || $trimmed === '{}') {
            return array();
        }
        $decoded = json_decode($trimmed, true);
        if (!is_array($decoded)) {
            throw new InvalidArgumentException('DATA_ENCRYPTION_PREVIOUS_KEYS_JSON must be a JSON object.');
        }
        $ring = array();
        foreach ($decoded as $kid => $b64) {
            if (!preg_match('/^[a-zA-Z0-9_-]{1,16}$/', (string) $kid)) {
                throw new InvalidArgumentException('Invalid previous key ID in keyring.');
            }
            $bin = base64_decode((string) $b64, true);
            if ($bin === false || strlen($bin) !== 32) {
                throw new InvalidArgumentException('Previous key "' . $kid . '" must decode to 32 bytes.');
            }
            $ring[(string) $kid] = $bin;
        }
        return $ring;
    }

    /**
     * Restrict requested Meta Graph API fields to an explicit minimal whitelist.
     *
     * @param string[] $allowedWhitelist
     * @return string[]
     */
    private static function parseCsvWhitelist(string $raw, array $allowedWhitelist): array
    {
        $requested = array_values(array_filter(array_map('trim', explode(',', $raw))));
        $filtered = array();
        foreach ($requested as $field) {
            if (in_array($field, $allowedWhitelist, true) && !in_array($field, $filtered, true)) {
                $filtered[] = $field;
            }
        }
        if (!in_array('id', $filtered, true)) {
            array_unshift($filtered, 'id');
        }
        return $filtered;
    }
}
