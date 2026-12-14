<?php

declare(strict_types=1);

namespace App\Http;

/**
 * Immutable HTTP request value object with trusted-proxy CIDR X-Forwarded-For IP resolution.
 */
final class Request
{
    public string $method;
    public string $path;
    /** @var array<string, string> */
    public array $query;
    /** @var array<string, string> */
    public array $post;
    public string $rawBody;
    public string $clientIp;
    /** @var array<string, string> */
    public array $headers;

    /**
     * @param array<string, string> $query
     * @param array<string, string> $post
     * @param array<string, string> $headers
     */
    public function __construct(
        string $method,
        string $path,
        array $query = array(),
        array $post = array(),
        string $rawBody = '',
        string $clientIp = '0.0.0.0',
        array $headers = array()
    ) {
        $this->method = strtoupper($method);
        $this->path = $path;
        $this->query = $query;
        $this->post = $post;
        $this->rawBody = $rawBody;
        $this->clientIp = $clientIp;
        $normalized = array();
        foreach ($headers as $k => $v) {
            $normalized[strtolower((string) $k)] = (string) $v;
        }
        $this->headers = $normalized;
    }

    /**
     * @param string[] $trustedProxyCidrs
     */
    public static function fromGlobals(array $trustedProxyCidrs = array()): self
    {
        $uri = isset($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '/';
        $path = parse_url($uri, PHP_URL_PATH);
        if (!is_string($path) || $path === '') {
            $path = '/';
        }

        $rawBody = file_get_contents('php://input');
        $remoteAddr = isset($_SERVER['REMOTE_ADDR']) ? trim((string) $_SERVER['REMOTE_ADDR']) : '0.0.0.0';

        $query = array();
        foreach ($_GET as $k => $v) {
            if (is_scalar($v)) {
                $query[(string) $k] = (string) $v;
            }
        }

        $post = array();
        foreach ($_POST as $k => $v) {
            if (is_scalar($v)) {
                $post[(string) $k] = (string) $v;
            }
        }

        $headers = array();
        foreach ($_SERVER as $k => $v) {
            if (strncmp($k, 'HTTP_', 5) === 0 && is_scalar($v)) {
                $name = str_replace('_', '-', strtolower(substr($k, 5)));
                $headers[$name] = (string) $v;
            }
        }

        $resolvedIp = self::resolveClientIp(
            $remoteAddr,
            isset($headers['x-forwarded-for']) ? $headers['x-forwarded-for'] : '',
            $trustedProxyCidrs
        );

        return new self(
            isset($_SERVER['REQUEST_METHOD']) ? (string) $_SERVER['REQUEST_METHOD'] : 'GET',
            $path,
            $query,
            $post,
            is_string($rawBody) ? $rawBody : '',
            $resolvedIp,
            $headers
        );
    }

    /**
     * Only trust X-Forwarded-For when REMOTE_ADDR belongs to trustedProxyCidrs; walk right-to-left.
     *
     * @param string[] $trustedProxyCidrs
     */
    public static function resolveClientIp(string $remoteAddr, string $xForwardedFor, array $trustedProxyCidrs): string
    {
        if ($xForwardedFor === '' || !self::ipMatchesAnyCidr($remoteAddr, $trustedProxyCidrs)) {
            return $remoteAddr;
        }

        $chain = array_values(array_filter(array_map('trim', explode(',', $xForwardedFor))));
        for ($i = count($chain) - 1; $i >= 0; $i--) {
            $candidate = $chain[$i];
            if (filter_var($candidate, FILTER_VALIDATE_IP) === false) {
                return $remoteAddr;
            }
            if (!self::ipMatchesAnyCidr($candidate, $trustedProxyCidrs)) {
                return $candidate;
            }
        }

        return count($chain) > 0 && filter_var($chain[0], FILTER_VALIDATE_IP) !== false
            ? $chain[0]
            : $remoteAddr;
    }

    /**
     * @param string[] $cidrs
     */
    private static function ipMatchesAnyCidr(string $ip, array $cidrs): bool
    {
        $ipBin = @inet_pton($ip);
        if ($ipBin === false) {
            return false;
        }

        foreach ($cidrs as $cidr) {
            $parts = explode('/', trim($cidr), 2);
            $subnet = $parts[0];
            $subnetBin = @inet_pton($subnet);
            if ($subnetBin === false || strlen($subnetBin) !== strlen($ipBin)) {
                continue;
            }

            $maxBits = strlen($ipBin) * 8;
            $prefixLen = isset($parts[1]) ? (int) $parts[1] : $maxBits;
            if ($prefixLen < 0 || $prefixLen > $maxBits) {
                continue;
            }

            if (self::cidrMatch($ipBin, $subnetBin, $prefixLen)) {
                return true;
            }
        }

        return false;
    }

    private static function cidrMatch(string $ipBin, string $subnetBin, int $prefixLen): bool
    {
        $fullBytes = intdiv($prefixLen, 8);
        $remBits = $prefixLen % 8;

        if ($fullBytes > 0 && substr($ipBin, 0, $fullBytes) !== substr($subnetBin, 0, $fullBytes)) {
            return false;
        }

        if ($remBits > 0) {
            $mask = (0xff << (8 - $remBits)) & 0xff;
            if ((ord($ipBin[$fullBytes]) & $mask) !== (ord($subnetBin[$fullBytes]) & $mask)) {
                return false;
            }
        }

        return true;
    }

    public function header(string $name): string
    {
        $lower = strtolower($name);
        return isset($this->headers[$lower]) ? $this->headers[$lower] : '';
    }

    /**
     * @return array<string, mixed>
     */
    public function jsonBody(): array
    {
        if ($this->rawBody === '') {
            return array();
        }
        $decoded = json_decode($this->rawBody, true);
        return is_array($decoded) ? $decoded : array();
    }
}
