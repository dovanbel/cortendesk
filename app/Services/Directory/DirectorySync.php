<?php

namespace App\Services\Directory;

use App\Contracts\Directory;
use App\Models\ConsoleAudit;
use App\Models\User;
use Illuminate\Support\Facades\Cache;

/**
 * Closes CortenDesk accounts whose Active Directory account is disabled,
 * expired, deleted or out of the allowed groups. A RustDesk sign-in lasts
 * weeks, so without this, someone who left would keep connecting.
 *
 * Any doubt about the answer means: change nothing, and say so.
 */
class DirectorySync
{
    private const STATUS_KEY = 'cortendesk:directory-sync:status';

    public function __construct(private readonly Directory $directory) {}

    /**
     * @return array{closed: list<string>, opened: list<string>, checked: int}
     *
     * @throws DirectoryUnavailable
     */
    public function run(bool $dryRun = false, bool $force = false): array
    {
        try {
            $result = $this->apply($dryRun, $force);
        } catch (DirectoryUnavailable $e) {
            if (! $dryRun) {
                self::record(false, $e->getMessage());
            }

            throw $e;
        }
        if (! $dryRun) {
            self::record(true, '');
        }

        return $result;
    }

    /** @return array{closed: list<string>, opened: list<string>, checked: int} */
    private function apply(bool $dryRun, bool $force): array
    {
        $open = [];
        foreach ($this->directory->allowedUsers() as $entry) {
            if ($entry->isOpen()) {
                $open[$entry->id] = $entry;
            }
        }
        if ($open === []) {
            throw new DirectoryUnavailable('the directory returned no allowed user at all, so nothing was changed');
        }

        $users = User::query()->where('auth_provider', User::PROVIDER_DIRECTORY)->orderBy('id')->get();
        $close = $users->filter(fn (User $u) => $u->is_active && ! isset($open[$u->directory_id]));
        // Only what this sync closed. An administrator's own "disable" stands.
        $reopen = $users->filter(fn (User $u) => ! $u->is_active && $u->directory_disabled_at !== null && isset($open[$u->directory_id]));

        if (! $force && $close->count() > DirectoryConfig::maxDisable()) {
            throw new DirectoryUnavailable($close->count().' accounts would be disabled, more than the limit of '.DirectoryConfig::maxDisable().', so nothing was changed');
        }

        if (! $dryRun) {
            foreach ($close as $user) {
                $user->forceFill(['is_active' => false, 'directory_disabled_at' => now()])->save();
                $user->revokeAllAccess();
                ConsoleAudit::system('user.disable', 'Disabled user '.$user->username.' (closed in Active Directory)', 'user', $user->username);
            }
            foreach ($reopen as $user) {
                $user->forceFill(['is_active' => true, 'directory_disabled_at' => null])->save();
                ConsoleAudit::system('user.enable', 'Enabled user '.$user->username.' (open again in Active Directory)', 'user', $user->username);
            }
            foreach ($users as $user) {
                if (isset($open[$user->directory_id])) {
                    DirectoryLogin::refresh($user, $open[$user->directory_id]);
                    $user->save();
                }
            }
        }

        return [
            'closed' => $close->pluck('username')->values()->all(),
            'opened' => $reopen->pluck('username')->values()->all(),
            'checked' => $users->count(),
        ];
    }

    private static function record(bool $ok, string $message): void
    {
        Cache::forever(self::STATUS_KEY, ['ok' => $ok, 'at' => now()->toIso8601String(), 'message' => $message]);
    }

    /** @return array{ok: bool, at: string, message: string}|null the last run, or null before the first */
    public static function status(): ?array
    {
        $status = Cache::get(self::STATUS_KEY);

        return is_array($status) ? $status : null;
    }
}
