<?php

declare(strict_types=1);

namespace App\Meta;

use App\Config\Config;
use App\Http\HttpClientInterface;
use App\Security\CryptoService;
use RuntimeException;

/**
 * Verifies Meta iOS Limited Login OIDC AuthenticationToken (RS256 JWT) against Meta JWKS.
 */
final class OidcJwtVerifier
{
    private const EXPECTED_ISSUER = 'https://www.facebook.com';

    private Config $config;
    private HttpClientInterface $http;
    private ?JwksCacheInterface $jwksCache;

    public function __construct(Config $config, HttpClientInterface $http, ?JwksCacheInterface $jwksCache = null)
    {
        $this->config = $config;
        $this->http = $http;
        $this->jwksCache = $jwksCache;
    }

    /**
     * Verify RS256 signature, issuer, audience, timestamps, and optional nonce.
     *
     * @return array{user_id: string, name: ?string, email: ?string, avatar_url: ?string, expires_at: ?int}
     */
    public function verify(string $jwt, ?string $expectedNonce = null, ?int $now = null): array
    {
        $parts = explode('.', trim($jwt));
        if (count($parts) !== 3) {
            throw new RuntimeException('Malformed OIDC JWT format.');
        }

        $header = json_decode(CryptoService::base64UrlDecode($parts[0]), true);
        $payload = json_decode(CryptoService::base64UrlDecode($parts[1]), true);
        $signature = CryptoService::base64UrlDecode($parts[2]);

        if (!is_array($header) || !is_array($payload)) {
            throw new RuntimeException('Invalid OIDC JWT JSON sections.');
        }

        if (($header['alg'] ?? '') !== 'RS256') {
            throw new RuntimeException('OIDC JWT algorithm must be RS256.');
        }

        $kid = isset($header['kid']) ? (string) $header['kid'] : '';
        if ($kid === '') {
            throw new RuntimeException('OIDC JWT header missing kid.');
        }

        $pemPublicKey = $this->resolvePublicKeyPem($kid, $now ?? time());
        $verified = openssl_verify(
            $parts[0] . '.' . $parts[1],
            $signature,
            $pemPublicKey,
            OPENSSL_ALGO_SHA256
        );
        if ($verified !== 1) {
            throw new RuntimeException('OIDC JWT RS256 signature verification failed.');
        }

        $iss = isset($payload['iss']) ? (string) $payload['iss'] : '';
        if (!hash_equals(self::EXPECTED_ISSUER, $iss)) {
            throw new RuntimeException('OIDC JWT issuer mismatch.');
        }

        $aud = isset($payload['aud']) ? (string) $payload['aud'] : '';
        if (!hash_equals($this->config->metaAppId, $aud)) {
            throw new RuntimeException('OIDC JWT audience mismatch.');
        }

        $current = $now ?? time();
        $exp = isset($payload['exp']) ? (int) $payload['exp'] : 0;
        if ($exp <= $current) {
            throw new RuntimeException('OIDC JWT is expired.');
        }

        if (isset($payload['iat']) && (int) $payload['iat'] > $current + 300) {
            throw new RuntimeException('OIDC JWT iat is in the future.');
        }

        if ($expectedNonce !== null && $expectedNonce !== '') {
            $tokenNonce = isset($payload['nonce']) ? (string) $payload['nonce'] : '';
            if ($tokenNonce === '' || !hash_equals($expectedNonce, $tokenNonce)) {
                throw new RuntimeException('OIDC JWT nonce mismatch.');
            }
        }

        $sub = isset($payload['sub']) ? trim((string) $payload['sub']) : '';
        if ($sub === '') {
            throw new RuntimeException('OIDC JWT missing sub claim.');
        }

        $avatarUrl = null;
        if (in_array('picture', $this->config->allowedFields, true) && isset($payload['picture']) && is_string($payload['picture'])) {
            $candidate = trim($payload['picture']);
            if ($candidate !== '' && strtolower((string) parse_url($candidate, PHP_URL_SCHEME)) === 'https') {
                $avatarUrl = $candidate;
            }
        }

        return array(
            'user_id' => $sub,
            'name' => in_array('name', $this->config->allowedFields, true) && isset($payload['name'])
                ? (string) $payload['name']
                : null,
            'email' => in_array('email', $this->config->allowedFields, true) && isset($payload['email'])
                ? (string) $payload['email']
                : null,
            'avatar_url' => $avatarUrl,
            'expires_at' => $exp,
        );
    }

    private function resolvePublicKeyPem(string $kid, int $now): string
    {
        if ($this->jwksCache !== null) {
            $cachedKeys = $this->jwksCache->get($this->config->jwksUrl, $now);
            if ($cachedKeys !== null) {
                $pem = self::findMatchingPem($cachedKeys, $kid);
                if ($pem !== null) {
                    return $pem;
                }
            }
        }

        // Cache miss or unknown kid (key rotation): fetch fresh JWKS once from Meta.
        $freshKeys = $this->fetchRemoteJwks();
        if ($this->jwksCache !== null) {
            $this->jwksCache->set($this->config->jwksUrl, $freshKeys, $this->config->jwksCacheTtlSeconds, $now);
        }

        $pem = self::findMatchingPem($freshKeys, $kid);
        if ($pem !== null) {
            return $pem;
        }

        throw new RuntimeException('Matching signing key not found in Meta JWKS.');
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private function fetchRemoteJwks(): array
    {
        $response = $this->http->get($this->config->jwksUrl);
        if ($response['status'] !== 200) {
            throw new RuntimeException('Failed to fetch Meta JWKS (HTTP ' . $response['status'] . ').');
        }

        $jwks = json_decode($response['body'], true);
        if (!is_array($jwks) || !isset($jwks['keys']) || !is_array($jwks['keys'])) {
            throw new RuntimeException('Invalid Meta JWKS response.');
        }

        $keys = array();
        foreach ($jwks['keys'] as $item) {
            if (is_array($item)) {
                $keys[] = $item;
            }
        }
        return $keys;
    }

    /**
     * @param array<int, array<string, mixed>> $keys
     */
    private static function findMatchingPem(array $keys, string $kid): ?string
    {
        foreach ($keys as $jwk) {
            if (($jwk['kid'] ?? '') !== $kid) {
                continue;
            }
            if (($jwk['kty'] ?? '') !== 'RSA' || empty($jwk['n']) || empty($jwk['e'])) {
                continue;
            }
            return self::jwkToPem((string) $jwk['n'], (string) $jwk['e']);
        }
        return null;
    }

    /**
     * Convert RSA JWK modulus/exponent into X.509 SubjectPublicKeyInfo PEM without third-party JWT libraries.
     */
    public static function jwkToPem(string $modulusB64Url, string $exponentB64Url): string
    {
        $modulus = CryptoService::base64UrlDecode($modulusB64Url);
        $exponent = CryptoService::base64UrlDecode($exponentB64Url);

        $modulusInt = self::asn1Integer($modulus);
        $exponentInt = self::asn1Integer($exponent);
        $rsaPublicKey = self::asn1Sequence($modulusInt . $exponentInt);

        // AlgorithmIdentifier: rsaEncryption OID (1.2.840.113549.1.1.1) + NULL
        $rsaOid = "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
        $algId = self::asn1Sequence($rsaOid);
        $bitString = "\x03" . self::asn1Length(strlen($rsaPublicKey) + 1) . "\x00" . $rsaPublicKey;
        $spki = self::asn1Sequence($algId . $bitString);

        return "-----BEGIN PUBLIC KEY-----\n"
            . chunk_split(base64_encode($spki), 64, "\n")
            . "-----END PUBLIC KEY-----\n";
    }

    private static function asn1Integer(string $unsignedBytes): string
    {
        $trimmed = ltrim($unsignedBytes, "\x00");
        if ($trimmed === '') {
            $trimmed = "\x00";
        }
        if ((ord($trimmed[0]) & 0x80) !== 0) {
            $trimmed = "\x00" . $trimmed;
        }
        return "\x02" . self::asn1Length(strlen($trimmed)) . $trimmed;
    }

    private static function asn1Sequence(string $content): string
    {
        return "\x30" . self::asn1Length(strlen($content)) . $content;
    }

    private static function asn1Length(int $length): string
    {
        if ($length < 128) {
            return chr($length);
        }
        $bytes = '';
        $temp = $length;
        while ($temp > 0) {
            $bytes = chr($temp & 0xff) . $bytes;
            $temp >>= 8;
        }
        return chr(0x80 | strlen($bytes)) . $bytes;
    }
}
