<?php

declare(strict_types=1);

namespace App\Http;

/**
 * Abstraction for outbound HTTPS calls so Meta verifiers remain unit-testable without network access.
 */
interface HttpClientInterface
{
    /**
     * Perform an HTTPS GET request.
     *
     * @param array<string, string> $headers
     * @return array{status: int, body: string}
     */
    public function get(string $url, array $headers = array()): array;
}
