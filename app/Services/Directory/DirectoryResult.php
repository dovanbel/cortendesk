<?php

namespace App\Services\Directory;

use App\Models\User;

/** How a directory sign-in ended. `message` is for the person, `note` for the log. */
final readonly class DirectoryResult
{
    public function __construct(
        public ?User $user = null,
        /** Null = the caller's usual "wrong username or password". */
        public ?string $message = null,
        public ?string $note = null,
        /** True when the password was never judged, so it is not a failed guess. */
        public bool $unavailable = false,
    ) {}
}
