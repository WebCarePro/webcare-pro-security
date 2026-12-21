<?php
declare(strict_types=1);
namespace WebCareProScanner\Security;

if (!defined('ABSPATH')) {
    exit;
}

class SecretVault {
    // Primary modern AEAD cipher with 128-bit authenticated integrity tags
    const CIPHER_GCM = 'aes-256-gcm';
    const PREFIX_GCM = 'webcare_gcm:';

    public const string VAULT_FORMAT_CHUNKED = 'V3_CHUNKED_GCM';
    public const CHUNK_SIZE           = 1048576; // 1 MB (1,048,576 bytes) chunking for constant memory
    public const string ARCHIVE_HEADER = "WEBCAREPROSCAN-ARCHIVE\n";

    /**
     * Derive a cryptographically uniform 256-bit (32-byte) key.
     * Priority:
     * 1. Isolated server environment variable 'WEBCARE_VAULT_KEY' (outside webroot)
     * 2. Dedicated wp-config.php constant 'WEBCARE_VAULT_KEY' (decoupled from WP auth salts)
     * 3. WordPress core secret salts (AUTH_KEY, SECURE_AUTH_KEY, AUTH_SALT)
     *
     * Fails closed: Never falls back to hardcoded strings.
     */
    public static function get_key(): string {
        // 1. Check for dedicated server environment variable (php-fpm, systemd, docker secret)
        $env_key = getenv('WEBCARE_VAULT_KEY');
        if (!empty($env_key)) {
            // If provided as a 64-character hexadecimal key (32 bytes), decode directly
            if (strlen($env_key) === 64 && ctype_xdigit($env_key)) {
                return (string) hex2bin($env_key);
            }
            return hash('sha256', (string) $env_key, true);
        }

        // 2. Check for dedicated wp-config.php constant
        if (defined('WEBCARE_VAULT_KEY') && !empty(WEBCARE_VAULT_KEY)) {
            $const_key = (string) WEBCARE_VAULT_KEY;
            if (strlen($const_key) === 64 && ctype_xdigit($const_key)) {
                return (string) hex2bin($const_key);
            }
            return hash('sha256', $const_key, true);
        }

        // 3. Fallback: Derive deterministically from valid WordPress secret salts
        $salt = '';
        if (defined('AUTH_KEY') && AUTH_KEY !== 'put your unique phrase here') {
            $salt .= AUTH_KEY;
        }
        if (defined('SECURE_AUTH_KEY') && SECURE_AUTH_KEY !== 'put your unique phrase here') {
            $salt .= SECURE_AUTH_KEY;
        }
        if (defined('LOGGED_IN_KEY') && LOGGED_IN_KEY !== 'put your unique phrase here') {
            $salt .= LOGGED_IN_KEY;
        }
        if (defined('AUTH_SALT') && AUTH_SALT !== 'put your unique phrase here') {
            $salt .= AUTH_SALT;
        }
        if (defined('SECURE_AUTH_SALT') && SECURE_AUTH_SALT !== 'put your unique phrase here') {
            $salt .= SECURE_AUTH_SALT;
        }
        if (defined('LOGGED_IN_SALT') && LOGGED_IN_SALT !== 'put your unique phrase here') {
            $salt .= LOGGED_IN_SALT;
        }

        if (empty($salt) && function_exists('wp_salt')) {
            try {
                $salt = wp_salt('auth') . wp_salt('secure_auth');
            } catch (\Throwable $e) {
                // Ignore
            }
        }

        // 4. Fallback: Auto-generate and securely persist a unique site salt in wp_options
        if (empty($salt)) {
            $db_salt = function_exists('get_option') ? get_option('webcareproscan_vault_salt') : false;
            if (empty($db_salt)) {
                $db_salt = function_exists('wp_generate_password')
                    ? wp_generate_password(64, true, true)
                    : bin2hex(random_bytes(32));
                if (function_exists('add_option')) {
                    \WebCareProScanner\Firewall\NextGen\RuntimeSqlRaspEngine::add_internal_option('webcareproscan_vault_salt', $db_salt, false);
                }
            }
            $salt = (string) $db_salt;
        }

        if (empty($salt)) {
            throw new \RuntimeException('SecretVault Key Derivation Failed: No cryptographically secure salt or secret key found in WordPress environment.');
        }

        // Always returns a true 256-bit (32 raw bytes) binary key
        return hash('sha256', $salt, true);
    }

    /**
     * Check if SecretVault is using an external key/salt source (env var, wp-config constant, or core salts)
     * versus falling back to DB-stored webcareproscan_vault_salt.
     *
     * @return bool True if derived from external key/salt; false if using database fallback salt.
     */
    public static function is_using_external_key(): bool {
        // 1. Env variable
        $env_key = getenv('WEBCARE_VAULT_KEY');
        if (!empty($env_key)) {
            return true;
        }

        // 2. wp-config.php constant
        if (defined('WEBCARE_VAULT_KEY') && !empty(WEBCARE_VAULT_KEY)) {
            return true;
        }

        // 3. WordPress core salts
        if (
            (defined('AUTH_KEY') && AUTH_KEY !== 'put your unique phrase here') ||
            (defined('SECURE_AUTH_KEY') && SECURE_AUTH_KEY !== 'put your unique phrase here') ||
            (defined('LOGGED_IN_KEY') && LOGGED_IN_KEY !== 'put your unique phrase here') ||
            (defined('AUTH_SALT') && AUTH_SALT !== 'put your unique phrase here') ||
            (defined('SECURE_AUTH_SALT') && SECURE_AUTH_SALT !== 'put your unique phrase here') ||
            (defined('LOGGED_IN_SALT') && LOGGED_IN_SALT !== 'put your unique phrase here')
        ) {
            return true;
        }

        if (function_exists('wp_salt')) {
            try {
                $test = wp_salt('auth');
                if (!empty($test) && $test !== 'put your unique phrase here') {
                    return true;
                }
            } catch (\Throwable $e) {
                // Ignore
            }
        }

        // Otherwise, it fell back to DB option webcareproscan_vault_salt
        return false;
    }

    /** Seal a value with the active data key, distinct from the installation signing key. */
    public static function encrypt(string $plain): string {
        return $plain === '' ? '' : self::encrypt_with_key($plain, VaultKeyring::key());
    }

    public static function encrypt_secret(string $plaintext): ?string {
        try {
            return self::encrypt($plaintext);
        } catch (\Throwable $error) {
            return null;
        }
    }

    public static function decrypt_secret(string $enc_payload): ?string {
        $result = self::decrypt_required($enc_payload);
        return $result === false ? null : $result;
    }

    public static function is_encrypted(string $value): bool {
        return str_starts_with($value, self::PREFIX_GCM);
    }

    public static function decrypt_required(string $value, ?string $snapshot = null): string|false {
        if (!self::is_encrypted($value)) {
            return false;
        }
        try {
            $raw = self::decode($value);
            if ($raw === false) {
                return false;
            }
            $key = VaultKeyring::key(bin2hex(substr($raw, 0, 16)), $snapshot);
            return self::open_record($raw, $key);
        } catch (\Throwable $error) {
            return false;
        }
    }

    public static function decrypt(string $value): string|false {
        return self::is_encrypted($value) ? self::decrypt_required($value) : $value;
    }

    public static function encrypt_with_key(string $value, string $key): string {
        $generation = (string) hex2bin(VaultKeyring::identifier($key));
        $iv = random_bytes(12);
        $tag = '';
        $cipher = openssl_encrypt($value, self::CIPHER_GCM, $key, OPENSSL_RAW_DATA, $iv, $tag, $generation, 16);
        if ($cipher === false || strlen($tag) !== 16) {
            throw new \RuntimeException('The vault value could not be encrypted.');
        }
        return self::PREFIX_GCM . base64_encode($generation . $iv . $tag . $cipher);
    }

    private static function decode(string $value): string|false {
        if (!self::is_encrypted($value)) {
            return false;
        }
        $raw = base64_decode(substr($value, strlen(self::PREFIX_GCM)), true);
        return $raw !== false && strlen($raw) >= 44 ? $raw : false;
    }

    private static function open_record(string $raw, string $key): string|false {
        $id = substr($raw, 0, 16);
        if (VaultKeyring::identifier($key) !== bin2hex($id)) {
            return false;
        }
        return openssl_decrypt(substr($raw, 44), self::CIPHER_GCM, $key, OPENSSL_RAW_DATA,
            substr($raw, 16, 12), substr($raw, 28, 16), $id);
    }

    public static function decrypt_with_key(string $value, string $key): string|false {
        $raw = self::decode($value);
        return $raw === false ? false : self::open_record($raw, $key);
    }

    public static function encrypt_file_to_vault(string $src_path, string $dest_path, ?string $binary_key = null): array {
        try {
            return VaultArchive::encrypt($src_path, $dest_path, $binary_key ?? VaultKeyring::key());
        } catch (\Throwable $error) {
            return ['success' => false, 'error' => __('The private archive could not be written and verified. Check vault storage and memory.', 'webcare-pro-security')];
        }
    }

    public static function decrypt_vault_to_file(string $vault_path, string $dest_path, ?string $binary_key = null): array {
        try {
            return VaultArchive::restore($vault_path, $dest_path, $binary_key);
        } catch (\Throwable $error) {
            return ['success' => false, 'error' => __('The private archive could not be authenticated and restored. Check the vault and its key.', 'webcare-pro-security')];
        }
    }

    public static function inspect_vault_file(string $vault_path): array {
        try {
            return VaultArchive::inspect($vault_path);
        } catch (\Throwable $error) {
            return ['valid' => false, 'error' => __('The private archive is missing, damaged or unsupported.', 'webcare-pro-security')];
        }
    }
    /**
     * Platform-aware directory metadata synchronization.
     *
     * Atomicity vs. Durability Note:
     * Atomic file replacement is achieved via rename(), which guarantees that any concurrent
     * reader sees either the old or the new file. Crash durability of directory entry metadata
     * (persisting the directory entry linking the inode across system crash or power loss)
     * requires fsync() on the containing directory.
     *
     * On POSIX operating systems (Linux, BSD, macOS) where directory file descriptors can be
     * opened in read-only mode and fsync() is supported, this method attempts to sync directory metadata.
     * On platforms/filesystems where directory descriptor fsync is unsupported (e.g. Windows, network shares),
     * or when open/fsync fails, this method returns false or null rather than claiming guaranteed durability.
     *
     * @param string $dir_path Directory path to sync
     * @return bool|null True if directory fsync succeeded, false if attempted and failed, null if unsupported/unavailable on platform.
     */
    public static function sync_directory_metadata(string $dir_path): ?bool {
        if (!function_exists('fsync') || DIRECTORY_SEPARATOR !== '/') {
            return null; // Platform does not support POSIX directory fsync (e.g. Windows)
        }

        if (!is_dir($dir_path)) {
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Directory handle for metadata durability.
        $dir_fp = @fopen($dir_path, 'r');
        if (!$dir_fp) {
            return false;
        }

        $synced = @fsync($dir_fp);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the directory handle.
        @fclose($dir_fp);

        return $synced !== false;
    }

}
