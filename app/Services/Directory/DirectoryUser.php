<?php

namespace App\Services\Directory;

final readonly class DirectoryUser
{
    public function __construct(
        /** objectGUID as hex: stays the same when the account is renamed or moved. */
        public string $id,
        public string $username,
        public string $dn,
        public string $name = '',
        public string $email = '',
        public bool $disabled = false,
        /** Unix time the account expires, or null for never. */
        public ?int $expiresAt = null,
    ) {}

    /** May this account be used right now, as far as the directory is concerned? */
    public function isOpen(): bool
    {
        return ! $this->disabled && ($this->expiresAt === null || $this->expiresAt > now()->timestamp);
    }
}
