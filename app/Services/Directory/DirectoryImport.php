<?php

namespace App\Services\Directory;

use App\Contracts\Directory;
use App\Models\ConsoleAudit;
use App\Models\User;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;

/**
 * Creates the accounts of everyone in the allowed groups at once, so devices
 * can be assigned before a person's first sign-in. Existing accounts are left
 * alone, and a taken name is reported: it does not prove it is the same person.
 */
class DirectoryImport
{
    public function __construct(private readonly Directory $directory) {}

    /**
     * @return array{created: list<string>, existing: int, taken: list<string>}
     *
     * @throws DirectoryUnavailable
     */
    public function run(): array
    {
        $result = ['created' => [], 'existing' => 0, 'taken' => []];
        $known = array_flip(User::query()->whereNotNull('directory_id')->pluck('directory_id')->all());
        // Nobody can use this password, so one slow hash serves them all.
        $password = Hash::make(Str::random(64));

        foreach ($this->directory->allowedUsers() as $entry) {
            if (isset($known[$entry->id])) {
                $result['existing']++;

                continue;
            }
            if (! $entry->isOpen()) {
                continue;
            }
            if (User::usernameTaken($entry->username)) {
                $result['taken'][] = $entry->username;

                continue;
            }

            $user = DirectoryLogin::newAccount($entry, $password);
            DirectoryLogin::refresh($user, $entry);
            try {
                $user->save();
            } catch (UniqueConstraintViolationException) {
                // They signed in for the first time at this very moment.
                $result['existing']++;

                continue;
            }
            ConsoleAudit::record('user.create', 'Created user '.$user->username.' (imported from Active Directory)', 'user', $user->username);
            $result['created'][] = $user->username;
        }

        return $result;
    }
}
