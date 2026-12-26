<?php

namespace App\Services\Directory;

use App\Models\Setting;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Support\Facades\Crypt;

/** The Active Directory settings, as saved on Settings -> SSO. */
final class DirectoryConfig
{
    /** Wrong passwords per person before CortenDesk stops asking the directory. */
    public const DEFAULT_MAX_FAILURES = 3;

    /** Minutes without a wrong password before the count starts again. */
    public const DEFAULT_FAILURE_MINUTES = 30;

    /** More accounts than this closed in one sync is treated as a wrong answer. */
    public const DEFAULT_MAX_DISABLE = 5;

    public static function enabled(): bool
    {
        return Setting::get('directory_enabled', '0') === '1';
    }

    /** @return list<string> ldaps:// addresses, tried in order */
    public static function servers(): array
    {
        return self::words((string) Setting::get('directory_servers', ''));
    }

    /** PEM certificates of the authority that signed the servers' certificates; empty = the system's list. */
    public static function caCertificate(): string
    {
        return trim((string) Setting::get('directory_ca_certificate', ''));
    }

    public static function baseDn(): string
    {
        return trim((string) Setting::get('directory_base_dn', ''));
    }

    public static function bindUser(): string
    {
        return trim((string) Setting::get('directory_bind_user', ''));
    }

    public static function bindPassword(): string
    {
        $stored = (string) Setting::get('directory_bind_password', '');

        try {
            return $stored === '' ? '' : Crypt::decryptString($stored);
        } catch (DecryptException) {
            return '';
        }
    }

    /** @return list<string> names or DNs of the groups whose members may sign in */
    public static function groups(): array
    {
        return array_values(array_filter(array_map('trim', preg_split('/\R/', (string) Setting::get('directory_groups', '')) ?: [])));
    }

    public static function maxFailures(): int
    {
        return max(1, (int) Setting::get('directory_max_failures', (string) self::DEFAULT_MAX_FAILURES));
    }

    public static function failureMinutes(): int
    {
        return max(1, (int) Setting::get('directory_failure_minutes', (string) self::DEFAULT_FAILURE_MINUTES));
    }

    public static function maxDisable(): int
    {
        return max(1, (int) Setting::get('directory_max_disable', (string) self::DEFAULT_MAX_DISABLE));
    }

    /** @return list<string> */
    public static function words(string $value): array
    {
        return array_values(array_filter(preg_split('/[\s,]+/', $value) ?: []));
    }

    /**
     * Only ldaps://, because people's passwords travel over this connection.
     */
    public static function isServerAddress(string $address): bool
    {
        return preg_match('#^ldaps://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:\d{1,5})?$#', $address) === 1;
    }
}
