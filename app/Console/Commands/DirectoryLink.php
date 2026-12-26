<?php

namespace App\Console\Commands;

use App\Contracts\Directory;
use App\Models\User;
use App\Services\Directory\DirectoryConfig;
use App\Services\Directory\DirectoryLogin;
use App\Services\Directory\DirectoryUnavailable;
use Illuminate\Console\Command;

/**
 * Turn an existing account (local or SSO) into an Active Directory one, keeping
 * its devices, groups and address books. Never done on its own at sign-in: an
 * equal name does not prove it is the same person.
 */
class DirectoryLink extends Command
{
    protected $signature = 'cortendesk:directory-link
        {username : The CortenDesk user to link}
        {--as= : Their name in Active Directory, when it differs}';

    protected $description = 'Link an existing console user to their Active Directory account';

    public function handle(Directory $directory): int
    {
        $user = User::forLogin((string) $this->argument('username'));
        if ($user === null) {
            return $this->refuse('No such CortenDesk user.');
        }
        if (! DirectoryConfig::enabled()) {
            return $this->refuse('Active Directory sign-in is off.');
        }
        if ($user->is_admin && ! $user->isDirectoryUser() && User::query()->whereKeyNot($user->id)
            ->where('is_admin', true)->where('is_active', true)->where('auth_provider', 'local')->doesntExist()) {
            return $this->refuse('This is the last local administrator, the way in when Active Directory is away. Keep it local.');
        }

        try {
            $entry = $directory->find((string) ($this->option('as') ?: $user->username));
        } catch (DirectoryUnavailable $e) {
            return $this->refuse('Active Directory did not answer: '.$e->getMessage());
        }
        if ($entry === null) {
            return $this->refuse('No such person in the allowed Active Directory groups.');
        }
        if (User::query()->where('directory_id', $entry->id)->whereKeyNot($user->id)->exists()) {
            return $this->refuse('That Active Directory account is already linked to another user.');
        }

        $user->forceFill([
            'auth_provider' => User::PROVIDER_DIRECTORY,
            'directory_id' => $entry->id,
            'oidc_sub' => null,
            'oidc_iss' => null,
            'oidc_status' => null,
        ]);
        DirectoryLogin::refresh($user, $entry);
        $user->save();

        $this->info("$user->username now signs in with Active Directory ($entry->dn).");

        return self::SUCCESS;
    }

    private function refuse(string $why): int
    {
        $this->error($why);

        return self::FAILURE;
    }
}
