<?php

namespace GatewayLogin;

/** Device IDs are never reused. Keep markers beyond the four-hour session cap. */
final class RevocationStore
{
    private const RETENTION = 5 * 3600;

    private static function directory(): string
    {
        return storage_path('app/gateway/revoked');
    }

    private static function marker(string $device): string
    {
        return self::directory().'/'.hash('sha256', config('gateway.app_id')."\0".$device);
    }

    public static function isRevoked(string $device): bool
    {
        $path = self::marker($device);
        clearstatcache(true, $path);

        return is_file($path);
    }

    public static function ready(): bool
    {
        $dir = self::directory();

        return (is_dir($dir) || @mkdir($dir, 0700, true) || is_dir($dir))
            && is_readable($dir) && is_writable($dir) && is_executable($dir);
    }

    public static function revoke(string $device): bool
    {
        if (! self::ready()) {
            return false;
        }

        $dir = self::directory();
        // Serialize only writers so cleanup cannot erase a concurrently renewed marker.
        $lock = @fopen($dir.'/.lock', 'c');
        if (! $lock) {
            return false;
        }

        try {
            if (! flock($lock, LOCK_EX) || ! @touch(self::marker($device))) {
                return false;
            }

            // Best effort, only on delivery. Never remove unrelated files.
            $cutoff = time() - self::RETENTION;
            clearstatcache();
            foreach (glob($dir.'/*') ?: [] as $file) {
                if (! preg_match('/\A[a-f0-9]{64}\z/', basename($file)) || is_link($file)) {
                    continue;
                }
                $modified = @filemtime($file);
                if ($modified !== false && $modified < $cutoff) {
                    @unlink($file);
                }
            }

            return true;
        } finally {
            fclose($lock);
        }
    }
}
