<?php

declare(strict_types=1);

namespace App\Http;

use RuntimeException;

/**
 * Strict HTTPS-only cURL client with TLS verification, timeouts, and disabled redirects.
 */
final class CurlHttpClient implements HttpClientInterface
{
    private int $timeoutSeconds;
    private int $connectTimeoutSeconds;

    public function __construct(int $timeoutSeconds = 5, int $connectTimeoutSeconds = 3)
    {
        $this->timeoutSeconds = $timeoutSeconds;
        $this->connectTimeoutSeconds = $connectTimeoutSeconds;
    }

    /**
     * @param array<string, string> $headers
     * @return array{status: int, body: string}
     */
    public function get(string $url, array $headers = array()): array
    {
        if (strncmp($url, 'https://', 8) !== 0) {
            throw new RuntimeException('Outbound requests must strictly use HTTPS.');
        }

        $ch = curl_init($url);
        if ($ch === false) {
            throw new RuntimeException('Failed to initialize cURL.');
        }

        $formattedHeaders = array();
        foreach ($headers as $name => $value) {
            $formattedHeaders[] = $name . ': ' . $value;
        }

        $options = array(
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HTTPGET => true,
            CURLOPT_TIMEOUT => $this->timeoutSeconds,
            CURLOPT_CONNECTTIMEOUT => $this->connectTimeoutSeconds,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_HTTPHEADER => $formattedHeaders,
        );
        if (defined('CURLPROTO_HTTPS')) {
            $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTPS;
            $options[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTPS;
        }

        curl_setopt_array($ch, $options);
        $body = curl_exec($ch);
        $errno = curl_errno($ch);
        $error = curl_error($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($errno !== 0 || !is_string($body)) {
            throw new RuntimeException('HTTPS request failed: ' . $error);
        }

        return array(
            'status' => $status,
            'body' => $body,
        );
    }
}
