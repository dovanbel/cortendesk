<?php

namespace App\Contracts;

use App\Services\Directory\DirectoryUnavailable;
use App\Services\Directory\DirectoryUser;

/**
 * The company directory (Active Directory) users sign in against. Every method
 * throws DirectoryUnavailable when it cannot give a trustworthy answer, so
 * "no" and "don't know" are never confused.
 */
interface Directory
{
    public const PASSWORD_OK = 'ok';

    public const PASSWORD_WRONG = 'wrong';

    /** The password is right, but Windows wants a new one first. */
    public const PASSWORD_EXPIRED = 'expired';

    /**
     * The member of an allowed group this name belongs to: `alice`,
     * `DOMAIN\alice` or `alice@example.com`.
     *
     * @throws DirectoryUnavailable
     */
    public function find(string $login): ?DirectoryUser;

    /**
     * @return self::PASSWORD_*
     *
     * @throws DirectoryUnavailable
     */
    public function checkPassword(DirectoryUser $user, #[\SensitiveParameter] string $password): string;

    /**
     * Every member of the allowed groups, disabled ones included.
     *
     * @return list<DirectoryUser>
     *
     * @throws DirectoryUnavailable
     */
    public function allowedUsers(): array;

    /**
     * When the domain locks an account: wrong passwords (0 = never) and the
     * minutes after which it forgets them. Null when it does not say.
     *
     * @return array{threshold: int, minutes: int}|null
     *
     * @throws DirectoryUnavailable
     */
    public function lockoutPolicy(): ?array;
}
