<?php

declare(strict_types=1);

namespace App\Security;

use RuntimeException;

/**
 * Provides AES-256-GCM encryption at rest with versioned key-rotation envelopes (v2:<kid>:...),
 * backward-compatible v1 decryption, blind indexing, and log redaction.
 */
final class CryptoService
{
    private const CIPHER = 'aes-256-gcm';
    private const IV_BYTES = 12;
    private const TAG_BYTES = 16;

    private string $activeKeyId;
    private string $encryptionKey;
    /** @var array<string, string> */
    private array $decryptionKeyRing;
    private string $blindIndexKey;

    /**
     * @param array<string, string> $previousEncryptionKeys Map of keyId => 32-byte key
     */
    public function __construct(
        string $encryptionKey,
        string $blindIndexKey,
        string $activeKeyId = 'k1',
        array $previousEncryptionKeys = array()
    ) {
        if (strlen($encryptionKey) !== 32 || strlen($blindIndexKey) !== 32) {
            throw new RuntimeException('CryptoService keys must be 32 bytes each.');
        }
        if (!preg_match('/^[a-zA-Z0-9_-]{1,16}$/', $activeKeyId)) {
            throw new RuntimeException('Invalid active encryption key ID.');
        }

        $this->activeKeyId = $activeKeyId;
        $this->encryptionKey = $encryptionKey;
        $this->blindIndexKey = $blindIndexKey;

        $this->decryptionKeyRing = array($activeKeyId => $encryptionKey);
        foreach ($previousEncryptionKeys as $kid => $key) {
            if (strlen($key) !== 32) {
                throw new RuntimeException('Previous encryption key must be 32 bytes.');
            }
            if (!isset($this->decryptionKeyRing[$kid])) {
                $this->decryptionKeyRing[(string) $kid] = $key;
            }
        }
    }

    /**
     * Encrypt a sensitive string with AES-256-GCM using active key ID and AAD context.
     */
    public function encrypt(string $plaintext, string $aadContext): string
    {
        $iv = random_bytes(self::IV_BYTES);
        $tag = '';
        $ciphertext = openssl_encrypt(
            $plaintext,
            self::CIPHER,
            $this->encryptionKey,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            $aadContext,
            self::TAG_BYTES
        );

        if ($ciphertext === false || strlen($tag) !== self::TAG_BYTES) {
            throw new RuntimeException('AES-256-GCM encryption failed.');
        }

        return 'v2:' . $this->activeKeyId . ':' . base64_encode($iv . $tag . $ciphertext);
    }

    /**
     * Decrypt and authenticate either v2:<kid>:<payload> or legacy v1:<payload>.
     */
    public function decrypt(string $encoded, string $aadContext): string
    {
        if (strncmp($encoded, 'v2:', 3) === 0) {
            $rest = substr($encoded, 3);
            $sep = strpos($rest, ':');
            if ($sep === false || $sep === 0) {
                throw new RuntimeException('Malformed v2 ciphertext envelope.');
            }
            $kid = substr($rest, 0, $sep);
            $payloadB64 = substr($rest, $sep + 1);
            if (!isset($this->decryptionKeyRing[$kid])) {
                throw new RuntimeException('Unknown encryption key ID: ' . $kid);
            }
            return $this->decryptWithKey($payloadB64, $this->decryptionKeyRing[$kid], $aadContext);
        }

        if (strncmp($encoded, 'v1:', 3) === 0) {
            $payloadB64 = substr($encoded, 3);
            foreach ($this->decryptionKeyRing as $candidateKey) {
                try {
                    return $this->decryptWithKey($payloadB64, $candidateKey, $aadContext);
                } catch (RuntimeException $e) {
                    continue;
                }
            }
            throw new RuntimeException('Ciphertext authentication or decryption failed.');
        }

        throw new RuntimeException('Unsupported ciphertext envelope version.');
    }

    private function decryptWithKey(string $payloadB64, string $key, string $aadContext): string
    {
        $raw = base64_decode($payloadB64, true);
        if ($raw === false || strlen($raw) < self::IV_BYTES + self::TAG_BYTES) {
            throw new RuntimeException('Malformed ciphertext payload.');
        }

        $iv = substr($raw, 0, self::IV_BYTES);
        $tag = substr($raw, self::IV_BYTES, self::TAG_BYTES);
        $ciphertext = substr($raw, self::IV_BYTES + self::TAG_BYTES);

        $plaintext = openssl_decrypt(
            $ciphertext,
            self::CIPHER,
            $key,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            $aadContext
        );

        if ($plaintext === false) {
            throw new RuntimeException('Ciphertext authentication or decryption failed.');
        }

        return $plaintext;
    }

    /**
     * Compute a deterministic HMAC-SHA256 blind index for exact-match DB lookups without plaintext storage.
     */
    public function blindIndex(string $value, string $purpose): string
    {
        return hash_hmac('sha256', $purpose . ':' . $value, $this->blindIndexKey);
    }

    public static function base64UrlEncode(string $binary): string
    {
        return rtrim(strtr(base64_encode($binary), '+/', '-_'), '=');
    }

    public static function base64UrlDecode(string $encoded): string
    {
        $padded = strtr($encoded, '-_', '+/');
        $mod = strlen($padded) % 4;
        if ($mod !== 0) {
            $padded .= str_repeat('=', 4 - $mod);
        }
        $decoded = base64_decode($padded, true);
        if ($decoded === false) {
            throw new RuntimeException('Invalid base64url encoding.');
        }
        return $decoded;
    }

    /**
     * Redact sensitive keys recursively before persisting audit metadata.
     *
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public static function redactArray(array $data): array
    {
        $sensitiveKeys = array(
            'access_token',
            'input_token',
            'authentication_token',
            'signed_request',
            'app_secret',
            'password',
            'email',
            'name',
            'picture',
            'avatar_url',
            'friends',
            'friend_id',
            'user_id',
            'meta_user_id',
            'authorization',
            'nonce',
        );

        $clean = array();
        foreach ($data as $k => $v) {
            $lower = strtolower((string) $k);
            if (in_array($lower, $sensitiveKeys, true)) {
                $clean[$k] = '[REDACTED]';
                continue;
            }
            if (is_array($v)) {
                $clean[$k] = self::redactArray($v);
            } else {
                $clean[$k] = $v;
            }
        }
        return $clean;
    }
}
