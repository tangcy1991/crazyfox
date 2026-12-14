<?php

declare(strict_types=1);

namespace App\Http;

/**
 * JSON HTTP response with security headers enforced by default.
 */
final class JsonResponse
{
    public int $status;
    /** @var array<string, mixed> */
    public array $body;

    /**
     * @param array<string, mixed> $body
     */
    public function __construct(int $status, array $body)
    {
        $this->status = $status;
        $this->body = $body;
    }

    public function send(): void
    {
        http_response_code($this->status);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store, no-cache, must-revalidate');
        header('Pragma: no-cache');
        header('X-Content-Type-Options: nosniff');
        echo json_encode($this->body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }
}
