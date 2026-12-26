<?php

namespace App\Services\Directory;

use App\Contracts\Directory;
use App\Models\ConsoleAudit;
use App\Models\User;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;

/**
 * Password sign-in against Active Directory, for the console and the RustDesk
 * client. The password is passed on to AD and never stored.
 *
 * Local accounts are not touched: a name that belongs to one is always checked
 * locally, so the local administrator is the way in while AD is away.
 */
class DirectoryLogin
{
    public function __construct(private readonly Directory $directory) {}

    /**
     * Does the directory decide for this name? `$account` is what
     * User::forLogin() found. A directory account stays one while the feature
     * is off: it is refused, rather than judged by its unusable local password.
     */
    public static function handles(?User $account): bool
    {
        return $account === null ? DirectoryConfig::enabled() : $account->isDirectoryUser();
    }

    public function attempt(string $login, #[\SensitiveParameter] string $password): DirectoryResult
    {
        if (! DirectoryConfig::enabled() || trim($login) === '' || $password === '') {
            return new DirectoryResult(note: 'directory sign-in is off or incomplete');
        }

        try {
            $entry = $this->directory->find($login);
            // One counter per person, whichever way they spell their name.
            $key = 'directory-login:'.($entry->id ?? sha1(mb_strtolower(trim($login))));

            // One at a time, or ten guesses sent together would all be let
            // through before the first one is counted.
            return Cache::lock($key.':lock', 30)->block(10, fn () => $this->decide($entry, $password, $key));
        } catch (LockTimeoutException) {
            return $this->tooMany();
        } catch (DirectoryUnavailable $e) {
            Log::error('Active Directory sign-in unavailable: '.$e->getMessage());

            return new DirectoryResult(message: __('directory.unavailable'), note: 'directory unavailable', unavailable: true);
        }
    }

    /** Is this the account's password, wherever that password lives? */
    public function passwordMatches(User $user, #[\SensitiveParameter] string $password): bool
    {
        return $user->isDirectoryUser()
            ? $this->attempt($user->username, $password)->user?->is($user) === true
            : Hash::check($password, $user->password);
    }

    private function decide(?DirectoryUser $entry, #[\SensitiveParameter] string $password, string $key): DirectoryResult
    {
        // Counts the way AD does: the count starts again only once the LAST
        // wrong password is old enough. Staying below AD's own limit, guesses
        // here can never lock the person's Windows account.
        $failures = (int) Cache::get($key, 0);
        if ($failures >= DirectoryConfig::maxFailures()) {
            return $this->tooMany();
        }

        // Someone unknown, closed or outside the allowed groups gets the same
        // answer as a wrong password.
        $verdict = $entry?->isOpen() ? $this->directory->checkPassword($entry, $password) : Directory::PASSWORD_WRONG;

        if ($verdict === Directory::PASSWORD_WRONG) {
            Cache::put($key, $failures + 1, now()->addMinutes(DirectoryConfig::failureMinutes()));

            return new DirectoryResult(note: match (true) {
                $entry === null => 'not in an allowed directory group',
                ! $entry->isOpen() => 'closed in the directory',
                default => null,
            });
        }

        if ($verdict === Directory::PASSWORD_EXPIRED) {
            return new DirectoryResult(message: __('directory.password_expired'), note: 'directory password expired');
        }

        Cache::forget($key);

        return $this->admit($entry);
    }

    private function tooMany(): DirectoryResult
    {
        return new DirectoryResult(
            message: __('directory.too_many_attempts', ['minutes' => DirectoryConfig::failureMinutes()]),
            note: 'too many wrong passwords',
        );
    }

    /** The person proved who they are: find or create their account here. */
    private function admit(DirectoryUser $entry): DirectoryResult
    {
        $user = User::query()->where('directory_id', $entry->id)->first();

        if ($user === null) {
            if (User::usernameTaken($entry->username)) {
                Log::warning('Directory sign-in refused: the username belongs to another CortenDesk account', ['username' => $entry->username]);

                return new DirectoryResult(message: __('directory.name_taken'), note: 'username belongs to another account');
            }

            $user = self::newAccount($entry, Str::random(64));
        } elseif (! $user->is_active && $user->directory_disabled_at === null) {
            return new DirectoryResult(message: __('messages.account_disabled_contact'), note: 'account disabled');
        } elseif (! $user->is_active) {
            // Closed by the sync, and open again in the directory.
            $user->forceFill(['is_active' => true, 'directory_disabled_at' => null]);
            ConsoleAudit::system('user.enable', 'Enabled user '.$user->username.' (open again in Active Directory)', 'user', $user->username);
        }

        self::refresh($user, $entry);
        $user->save();

        return new DirectoryResult(user: $user);
    }

    /** An unsaved account for this person. The password is never usable: handles() sends them to the directory. */
    public static function newAccount(DirectoryUser $entry, #[\SensitiveParameter] string $password): User
    {
        return (new User)->forceFill([
            'username' => $entry->username,
            'password' => $password,
            'is_admin' => false,
            'is_active' => true,
            'auth_provider' => User::PROVIDER_DIRECTORY,
            'directory_id' => $entry->id,
        ]);
    }

    /** Take over name, email and a renamed login, unless another account holds them. */
    public static function refresh(User $user, DirectoryUser $entry): void
    {
        if ($user->username !== $entry->username && ! User::usernameTaken($entry->username, $user->id)) {
            $user->username = $entry->username;
        }
        if ($entry->name !== '') {
            $user->name = $entry->name;
        }
        if ($entry->email !== '' && $entry->email !== mb_strtolower((string) $user->email)
            && ! User::query()->whereRaw('LOWER(email) = ?', [$entry->email])->whereKeyNot($user->id ?? 0)->exists()) {
            $user->email = $entry->email;
        }
    }
}
