<?php

use App\Livewire\DeviceDetail;
use App\Livewire\DeviceList;
use App\Models\AddressBook;
use App\Models\AddressBookRule;
use App\Models\ApiToken;
use App\Models\ClientToken;
use App\Models\ConsoleAudit;
use App\Models\Device;
use App\Models\User;
use App\Services\AssignedDevicesBook;
use App\Services\Backups\BackupService;
use Livewire\Livewire;

/*
 * The RustDesk password stored for a device, and the "My devices" book its
 * owner's client gets from it.
 */

const WS_PASSWORD = 'Workstation-Pa55'; // gitleaks:allow (made up for the test)

function workstation(?User $owner, ?string $password = WS_PASSWORD, array $attrs = []): Device
{
    static $n = 0;
    $n++;

    $device = Device::create($attrs + [
        'rustdesk_id' => (string) (700000000 + $n),
        'uuid' => 'ws-'.$n,
        'hostname' => 'WS-'.$n,
        'os' => 'windows / Windows 11 Pro',
        'username' => 'someone',
        'user_id' => $owner?->id,
    ]);
    $device->setConnectPassword($password);

    return $device;
}

/** What a RustDesk client of $user is told: the books, and the peers of ours. */
function clientBooks(User $user): array
{
    $token = ClientToken::issue($user)->token;
    $headers = ['Authorization' => 'Bearer '.$token];
    app('auth')->forgetGuards();

    return [
        test()->postJson('/api/ab/shared/profiles?current=1&pageSize=100', [], $headers)->assertOk()->json(),
        test()->postJson('/api/ab/peers?current=1&pageSize=100&ab='.AssignedDevicesBook::GUID, [], $headers)->assertOk()->json(),
        $headers,
    ];
}

it('gives the owner a read-only book with the device and its password', function () {
    $owner = User::factory()->create();
    $device = workstation($owner, attrs: ['alias' => 'Edit suite 4']);

    [$profiles, $peers] = clientBooks($owner);

    expect($profiles['total'])->toBe(1)
        ->and($profiles['data'][0])->toMatchArray([
            'guid' => AssignedDevicesBook::GUID,
            'name' => 'My devices',
            'owner' => '',
            'rule' => AddressBookRule::PERM_READ,
        ])
        ->and($peers['total'])->toBe(1)
        ->and($peers['data'][0])->toMatchArray([
            'id' => $device->rustdesk_id,
            'alias' => 'Edit suite 4',
            'hostname' => $device->hostname,
            'platform' => 'Windows',
            'tags' => [],
            'password' => WS_PASSWORD,
        ])
        ->and(AddressBook::where('is_personal', false)->count())->toBe(0);
});

it('answers with the same fields as a stored shared book', function () {
    $owner = User::factory()->create();
    workstation($owner);
    $book = AddressBook::create(['name' => 'Real', 'owner_user_id' => $owner->id, 'is_personal' => false]);
    $book->entries()->create(['rustdesk_id' => '1', 'password_enc' => encrypt('x', false)]);

    [$profiles, $peers, $headers] = clientBooks($owner);
    $real = $this->postJson('/api/ab/peers?ab='.$book->guid, [], $headers)->json('data.0');

    expect(array_keys($peers['data'][0]))->toBe(array_keys($real))
        ->and(array_keys($profiles['data'][0]))->toBe(array_keys($profiles['data'][1]));
    $this->postJson('/api/ab/tags/'.AssignedDevicesBook::GUID, [], $headers)->assertOk()->assertExactJson([]);
});

it('changes nothing for a user without a stored password', function () {
    $owner = User::factory()->create();
    workstation($owner, null);

    [$profiles, $peers] = clientBooks($owner);

    expect($profiles)->toBe(['total' => 0, 'data' => []])
        ->and($peers)->toBe(['error' => 'Address book not found']);
});

it('tells nobody but the owner, not even an administrator', function () {
    workstation(User::factory()->create());
    workstation(null);

    foreach ([User::factory()->create(), User::factory()->admin()->create()] as $other) {
        [$profiles, $peers] = clientBooks($other);
        expect($profiles['data'])->toBe([])->and($peers)->not->toHaveKey('data');
    }
});

it('follows the assignment at once', function () {
    [$first, $second] = User::factory()->count(2)->create();
    $device = workstation($first);
    $device->update(['user_id' => $second->id]);

    expect(clientBooks($first)[1])->not->toHaveKey('data')
        ->and(clientBooks($second)[1]['data'][0]['password'])->toBe(WS_PASSWORD);
});

it('leaves out devices that are deleted, pending or cannot be controlled', function () {
    $owner = User::factory()->create();
    workstation($owner)->delete();
    workstation($owner, attrs: ['status' => Device::STATUS_PENDING]);
    workstation($owner, attrs: ['os' => 'ios / 18']);
    $good = workstation($owner);

    expect(array_column(clientBooks($owner)[1]['data'], 'id'))->toBe([$good->rustdesk_id]);
});

it('leaves out a password it cannot read, instead of failing', function () {
    $owner = User::factory()->create();
    workstation($owner)->forceFill(['connect_password_enc' => 'not encrypted'])->save();

    expect(clientBooks($owner)[0]['data'])->toBe([]);
});

it('pages through the devices', function () {
    $owner = User::factory()->create();
    $ids = array_map(fn () => workstation($owner)->rustdesk_id, range(1, 3));
    $headers = clientBooks($owner)[2];

    $page = $this->postJson('/api/ab/peers?current=2&pageSize=2&ab='.AssignedDevicesBook::GUID, [], $headers)->json();

    expect($page['total'])->toBe(3)->and(array_column($page['data'], 'id'))->toBe([$ids[2]]);
});

it('takes another name when a shared book already has it', function () {
    $owner = User::factory()->create();
    workstation($owner);
    AddressBook::create(['name' => 'My devices', 'owner_user_id' => $owner->id, 'is_personal' => false]);

    expect(array_column(clientBooks($owner)[0]['data'], 'name'))->toBe(['My devices (2)', 'My devices']);
});

it('refuses every change to the book', function () {
    $owner = User::factory()->create();
    $device = workstation($owner);
    $headers = clientBooks($owner)[2];
    $guid = AssignedDevicesBook::GUID;

    foreach ([
        ['POST', "peer/add/$guid", ['id' => '5']],
        ['PUT', "peer/update/$guid", ['id' => $device->rustdesk_id, 'password' => 'other']],
        ['DELETE', "peer/$guid", [$device->rustdesk_id]],
        ['POST', "tag/add/$guid", ['name' => 't']],
        ['DELETE', "tag/$guid", ['t']],
    ] as [$method, $path, $body]) {
        $this->json($method, '/api/ab/'.$path, $body, $headers)->assertExactJson(['error' => 'Permission denied']);
    }

    expect($device->fresh()->connectPassword())->toBe(WS_PASSWORD);
});

it('signs the web client in to an assigned device', function () {
    $owner = User::factory()->create();
    $device = workstation($owner);
    $ask = fn (User $u) => $this->actingAs($u)->postJson('/webclient/address-book-password', ['id' => $device->rustdesk_id, 'salt' => 'Zx8pQ2']);

    $ask($owner)->assertOk()->assertExactJson(['hash' => hash('sha256', WS_PASSWORD.'Zx8pQ2')]);
    $ask(User::factory()->create())->assertNotFound();
});

it('sets, keeps and removes the password in the device editor, and never shows it', function () {
    $device = workstation(null, null);
    $editor = Livewire::actingAs(User::factory()->admin()->create())
        ->test(DeviceDetail::class, ['deviceId' => $device->id]);

    $editor->call('editDevice')->assertSet('formPasswordSet', false)
        ->set('formPassword', WS_PASSWORD)->call('save')->assertHasNoErrors()->assertSet('formPassword', '');
    expect($device->fresh()->connectPassword())->toBe(WS_PASSWORD)
        ->and($device->fresh()->connect_password_enc)->not->toContain(WS_PASSWORD);

    $editor->call('editDevice')->assertSet('formPasswordSet', true)->assertSet('formPassword', '')
        ->assertDontSee(WS_PASSWORD)->set('formAlias', 'New name')->call('save');
    expect($device->fresh()->connectPassword())->toBe(WS_PASSWORD)->and($device->fresh()->alias)->toBe('New name');

    $editor->call('editDevice')->set('formPasswordClear', true)->call('save');
    expect($device->fresh()->connect_password_enc)->toBeNull();

    $audit = ConsoleAudit::where('action', 'device.password')->orderBy('id')->get();
    expect($audit)->toHaveCount(2)
        ->and($audit->toJson())->toContain('password set')->toContain('password removed')->not->toContain(WS_PASSWORD);
});

it('takes a password for a device registered in advance', function () {
    Livewire::actingAs(User::factory()->admin()->create())->test(DeviceList::class)
        ->call('create')->set('formRustdeskId', '799999999')->set('formPassword', WS_PASSWORD)->call('save')->assertHasNoErrors();

    expect(Device::where('rustdesk_id', '799999999')->first()->connectPassword())->toBe(WS_PASSWORD);
});

it('sets and removes the password through the automation API, which never returns it', function () {
    $device = workstation(null, null);
    $token = fn (string $level) => ['Authorization' => 'Bearer '.ApiToken::issue(User::factory()->admin()->create(), uniqid(), ['device' => $level])[1]];
    $put = fn (array $body, string $level = 'rw') => $this->putJson("/api/v1/devices/{$device->id}/password", $body, $token($level));

    $put(['password' => 'x'], 'r')->assertForbidden();
    $put([])->assertStatus(422);
    expect($device->fresh()->connect_password_enc)->toBeNull();

    $answer = $put(['password' => WS_PASSWORD])->assertOk()->assertJsonPath('data.has_password', true);
    expect($answer->getContent())->not->toContain(WS_PASSWORD)->not->toContain('connect_password_enc')
        ->and($device->fresh()->connectPassword())->toBe(WS_PASSWORD);

    $put(['password' => null])->assertOk()->assertJsonPath('data.has_password', false);
    expect($device->fresh()->connect_password_enc)->toBeNull();
});

it('keeps the encrypted password out of a serialized device and re-keys it on restore', function () {
    expect(workstation(null)->toArray())->not->toHaveKey('connect_password_enc')
        ->and(BackupService::ENCRYPTED_COLUMNS['devices'])->toBe(['connect_password_enc']);
});
