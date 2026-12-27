<?php

namespace App\Services;

use App\Models\AddressBook;
use App\Models\AddressBookEntry;
use App\Models\Device;
use App\Models\User;
use Illuminate\Support\Collection;

/**
 * A read-only address book with the devices assigned to a user and the
 * RustDesk password stored for each, so the owner connects without being
 * asked for it.
 *
 * RustDesk uses a saved password only for a card in a shared address book, not
 * for the same device under "Accessible devices". So the owner gets a book, but
 * one that exists in no table: it is worked out on every request, and a device
 * assigned to somebody else is gone from it at once. Without a stored password
 * there is no book, and clients see what they always saw.
 *
 * Only the owner gets it. Administrators and people who reach a device through
 * a device group do not; shared address books are there for them.
 */
class AssignedDevicesBook
{
    /** The same for everybody: whose devices it lists depends on who asks. */
    public const GUID = 'a5516ed0-0000-4000-8000-000000000000';

    /**
     * The user's book with its entries, not saved, or null when no device of
     * theirs has a password. Clients tell books apart by name, so the name
     * avoids the ones given.
     *
     * @param  iterable<int, string>  $takenNames
     */
    public static function for(User $user, iterable $takenNames = []): ?AddressBook
    {
        $entries = self::entries($user);
        if ($entries->isEmpty()) {
            return null;
        }

        $taken = collect($takenNames);
        $base = $name = __('address_books.my_devices');
        for ($i = 2; $taken->contains($name); $i++) {
            $name = $base.' ('.$i.')';
        }

        $book = new AddressBook(['guid' => self::GUID, 'name' => $name, 'is_personal' => false]);
        $book->setRelation('owner', null)
            ->setRelation('tags', $book->newCollection())
            ->setRelation('rules', $book->newCollection())
            ->setRelation('entries', $entries);
        $entries->each(fn (AddressBookEntry $e) => $e->setRelation('addressBook', $book));

        return $book;
    }

    /** The entry for one device, or null when it is not this user's or has no password. */
    public static function entryFor(User $user, string $peerId): ?AddressBookEntry
    {
        return self::for($user)?->entries->firstWhere('rustdesk_id', $peerId);
    }

    /** @return Collection<int, AddressBookEntry> */
    private static function entries(User $user): Collection
    {
        return Device::query()
            ->approved()
            ->where('user_id', $user->id)
            ->whereNotNull('connect_password_enc')
            ->orderBy('rustdesk_id')
            ->get()
            // Unreadable after a changed APP_KEY: leave it out, the client asks.
            ->filter(fn (Device $d) => $d->canBeControlled() && $d->connectPassword() !== null)
            ->map(fn (Device $d) => new AddressBookEntry(
                ['password_enc' => $d->connect_password_enc] + DeviceAddressBooks::entryAttributes($d)
            ))
            ->values();
    }
}
