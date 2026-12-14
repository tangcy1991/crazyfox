<?php

declare(strict_types=1);

namespace App\Meta;

/**
 * Caches Meta OIDC JWKS in APCu (when enabled) or atomic local files with 0600 permissions.
 */
final class FileJwksCache implements JwksCacheInterface
{
    private string $cacheDir;

    public function __construct(string $cacheDir = '')
    {
        $resolved = trim($cacheDir) !== '' ? rtrim($cacheDir, '/\\') : (sys_get_temp_dir() . '/meta-platform-jwks');
        $this->cacheDir = $resolved;
    }

    public function get(string $cacheKey, int $now): ?array
    {
        $safeKey = hash('sha256', $cacheKey);

        if (function_exists('apcu_enabled') && apcu_enabled()) {
            $ok = false;
            $val = apcu_fetch('jwks_' . $safeKey, $ok);
            if ($ok && is_array($val) && isset($val['exp'], $val['keys']) && (int) $val['exp'] > $now) {
                return is_array($val['keys']) ? $val['keys'] : null;
            }
        }

        $path = $this->cacheDir . '/' . $safeKey . '.json';
        if (!is_file($path)) {
            return null;
        }

        $raw = @file_get_contents($path);
        if (!is_string($raw) || $raw === '') {
            return null;
        }

        $decoded = json_decode($raw, true);
        if (!is_array($decoded) || !isset($decoded['exp'], $decoded['keys']) || (int) $decoded['exp'] <= $now) {
            return null;
        }

        return is_array($decoded['keys']) ? $decoded['keys'] : null;
    }

    public function set(string $cacheKey, array $keys, int $ttlSeconds, int $now): void
    {
        $safeKey = hash('sha256', $cacheKey);
        $entry = array(
            'exp' => $now + $ttlSeconds,
            'keys' => $keys,
        );

        if (function_exists('apcu_enabled') && apcu_enabled()) {
            apcu_store('jwks_' . $safeKey, $entry, $ttlSeconds);
        }

        if (!is_dir($this->cacheDir)) {
            @mkdir($this->cacheDir, 0700, true);
        }

        $path = $this->cacheDir . '/' . $safeKey . '.json';
        $tmp = $this->cacheDir . '/' . $safeKey . '.' . bin2hex(random_bytes(6)) . '.tmp';
        $encoded = json_encode($entry, JSON_UNESCAPED_SLASHES);
        if (!is_string($encoded)) {
            return;
        }

        if (@file_put_contents($tmp, $encoded, LOCK_EX) !== false) {
            @chmod($tmp, 0600);
            @rename($tmp, $path);
        }
    }
}
