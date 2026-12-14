<?php

declare(strict_types=1);

namespace App\Storage;

use App\Config\Config;
use PDO;

/**
 * PDO factory enforcing strict error handling, disabled emulation, and optional MySQL TLS verification.
 */
final class Database
{
    public static function connect(Config $config): PDO
    {
        if (strncmp($config->dbDsn, 'sqlite:', 7) === 0) {
            $path = substr($config->dbDsn, 7);
            if ($path !== ':memory:' && $path !== '') {
                $dir = dirname($path);
                if (!is_dir($dir)) {
                    mkdir($dir, 0750, true);
                }
            }
        }

        $options = array(
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        );

        if (strncmp($config->dbDsn, 'mysql:', 6) === 0 && $config->dbSslCa !== '') {
            if (defined('PDO::MYSQL_ATTR_SSL_CA')) {
                $options[PDO::MYSQL_ATTR_SSL_CA] = $config->dbSslCa;
            }
            if (defined('PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT')) {
                $options[PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT] = $config->dbSslVerify;
            }
        }

        return new PDO(
            $config->dbDsn,
            $config->dbUser !== '' ? $config->dbUser : null,
            $config->dbPass !== '' ? $config->dbPass : null,
            $options
        );
    }

    /**
     * Execute SQL schema statements from file (intended for local test setup / initialization).
     */
    public static function applySchemaFile(PDO $pdo, string $schemaFile): void
    {
        $sql = file_get_contents($schemaFile);
        if ($sql === false) {
            throw new \RuntimeException('Failed to read schema file: ' . $schemaFile);
        }
        foreach (explode(';', $sql) as $statement) {
            $trimmed = trim($statement);
            if ($trimmed !== '') {
                $pdo->exec($trimmed);
            }
        }
    }
}
