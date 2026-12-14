<?php

declare(strict_types=1);

namespace App\Http;

/**
 * HTML HTTP response enforcing strict Content-Security-Policy and framing protections.
 */
final class HtmlResponse
{
    public int $status;
    public string $html;

    public function __construct(int $status, string $html)
    {
        $this->status = $status;
        $this->html = $html;
    }

    public function send(): void
    {
        http_response_code($this->status);
        header('Content-Type: text/html; charset=utf-8');
        header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
        header('X-Frame-Options: DENY');
        header('X-Content-Type-Options: nosniff');
        header('Referrer-Policy: no-referrer');
        header('Cache-Control: no-store, no-cache, must-revalidate');
        header('Pragma: no-cache');
        echo $this->html;
    }
}
