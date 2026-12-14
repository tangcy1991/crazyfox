<?php

declare(strict_types=1);

namespace App\Meta;

/**
 * Cache abstraction for Meta OIDC JWKS payloads.
 */
interface JwksCacheInterface
{
    /**
     * @return ?array<int, array<string, mixed>>
     */
    public function get(string $cacheKey, int $now): ?array;

    /**
     * @param array<int, array<string, mixed>> $keys
     */
    public function set(string $cacheKey, array $keys, int $ttlSeconds, int $now): void;
}
