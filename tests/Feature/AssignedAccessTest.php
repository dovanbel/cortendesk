<?php

use App\Livewire\SettingsPage;
use App\Models\ClientToken;
use App\Models\ConsoleAudit;
use App\Models\Device;
use App\Models\DeviceGroup;
use App\Models\GroupAccess;
use App\Models\Setting;
use App\Models\User;
use App\Models\UserGroup;
use App\Services\ServerLink;
use Livewire\Livewire;

/*
 * Server access "Assigned devices only": the policy tells hbbs which devices
 * each user may reach, by the console's own visibility rule. hbbs checks it
 * (cortendesk-server, tests/access_policy.rs). Reuses linkOn(), linkHeaders()
 * and linkDevice() from ServerLinkTest.
 */

const USER_ACCESS_AGENT = 'cortendesk-server/1.6.0 (user-access)';

function assignedOnly(): void
{
    linkOn();
    Setting::put('server_access_mode', ServerLink::MODE_ASSIGNED);
}

function fetchPolicy(): array
{
    return test()->getJson('/api/server/policy', linkHeaders())->assertOk()->json();
}

/** What the policy lets a user reach: every approved device, a list, or nothing. */
function reachableBy(array $policy, User $user): array
{
    return in_array((string) $user->id, $policy['all_access'], true)
        ? [...$policy['allow'], ...$policy['incoming_only']]
        : ($policy['user_devices'][$user->id] ?? []);
}

// ---- the policy ---------------------------------------------------------------

it('sends no user data in the other modes', function (string $mode) {
    linkOn();
    Setting::put('server_access_mode', $mode);
    $user = User::factory()->create();
    linkDevice('100000001', ['user_id' => $user->id]);
    ClientToken::issue($user, ['id' => '100000001']);

    $policy = fetchPolicy();

    expect($policy['mode'])->toBe($mode)
        ->and(array_keys($policy))->toBe(['mode', 'allow', 'incoming_only', 'tokens', 'ip_match']);
})->with([ServerLink::MODE_OPEN, ServerLink::MODE_APPROVED]);

it('reads an unknown stored mode as open', function () {
    Setting::put('server_access_mode', 'something-else');

    expect(ServerLink::mode())->toBe('open');
});

it('still sends the approved mode, so an older ID server does not fall open', function () {
    assignedOnly();
    Setting::put('server_ip_match', '1');

    $policy = fetchPolicy();

    expect($policy['mode'])->toBe('approved')
        ->and($policy['user_access'])->toBeTrue()
        ->and($policy['ip_match'])->toBeFalse();
});

it('gives a user the devices assigned to them and nobody else', function () {
    assignedOnly();
    $alice = User::factory()->create();
    $bob = User::factory()->create();
    $admin = User::factory()->admin()->create();
    linkDevice('100000001', ['user_id' => $alice->id]);
    linkDevice('100000002');
    $token = ClientToken::issue($alice, ['id' => '100000009']);

    $policy = fetchPolicy();

    expect($policy['user_devices'])->toBe([$alice->id => ['100000001']])
        ->and($policy['all_access'])->toBe([(string) $admin->id])
        ->and($policy['token_users'])->toBe([hash('sha256', $token->token) => (string) $alice->id])
        ->and(reachableBy($policy, $bob))->toBe([]);
});

it('takes a device away as soon as it is unassigned', function () {
    assignedOnly();
    $alice = User::factory()->create();
    $device = linkDevice('100000001', ['user_id' => $alice->id]);
    expect(reachableBy(fetchPolicy(), $alice))->toBe(['100000001']);

    $device->update(['user_id' => null]);

    expect(reachableBy(fetchPolicy(), $alice))->toBe([]);
});

it('leaves out disabled users and sign-ups still waiting for approval', function () {
    assignedOnly();
    $disabled = User::factory()->create(['is_active' => false]);
    $disabledAdmin = User::factory()->admin()->create(['is_active' => false]);
    $waiting = User::factory()->create();
    $waiting->forceFill(['oidc_status' => 'pending'])->save();
    linkDevice('100000001', ['user_id' => $disabled->id]);
    linkDevice('100000002', ['user_id' => $waiting->id]);

    $policy = fetchPolicy();

    expect($policy['user_devices'])->toBe([])
        ->and($policy['all_access'])->not->toContain((string) $disabledAdmin->id);
});

it('leaves out devices that are pending or in the recycle bin', function () {
    assignedOnly();
    $alice = User::factory()->create();
    linkDevice('100000001', ['user_id' => $alice->id, 'status' => Device::STATUS_PENDING]);
    linkDevice('100000002', ['user_id' => $alice->id])->delete();

    expect(reachableBy(fetchPolicy(), $alice))->toBe([]);
});

it('matches what each user sees in the console, however access was given', function () {
    assignedOnly();
    $groups = collect(range(1, 5))->map(fn ($n) => DeviceGroup::create(['name' => "Group $n"]));
    [$direct, $viaTeam, $viaUserGrant, $viaTeamGrant, $none] = $groups->all();
    $team = UserGroup::create(['name' => 'Team']);

    $users = collect([
        'admin' => User::factory()->admin()->create(),
        'owner' => User::factory()->create(),
        'direct' => User::factory()->create(),
        'team' => User::factory()->create(),
        'grant' => User::factory()->create(),
        'nothing' => User::factory()->create(),
    ]);
    $users['direct']->deviceGroups()->attach($direct);
    $team->users()->attach($users['team']);
    $viaTeam->belongsToMany(UserGroup::class, 'device_group_user_group')->attach($team);
    GroupAccess::syncAccessors(GroupAccess::TARGET_DEVICE_GROUP, $viaTeamGrant->id, [$team->id]);
    GroupAccess::create([
        'accessor_type' => GroupAccess::ACCESSOR_USER, 'accessor_id' => $users['grant']->id,
        'target_type' => GroupAccess::TARGET_DEVICE_GROUP, 'target_id' => $viaUserGrant->id,
    ]);

    $n = 100000000;
    foreach ($groups as $group) {
        linkDevice((string) ++$n, ['device_group_id' => $group->id]);
        linkDevice((string) ++$n, ['device_group_id' => $group->id, 'can_initiate' => false]);
        linkDevice((string) ++$n, ['device_group_id' => $group->id, 'status' => Device::STATUS_PENDING]);
    }
    linkDevice((string) ++$n, ['user_id' => $users['owner']->id]);
    linkDevice((string) ++$n, ['user_id' => $users['owner']->id, 'device_group_id' => $none->id]);
    // Owned and in a group they have: listed once.
    linkDevice((string) ++$n, ['user_id' => $users['direct']->id, 'device_group_id' => $direct->id]);

    $policy = fetchPolicy();

    $counts = [];
    foreach ($users as $name => $user) {
        $visible = Device::query()->visibleTo($user->fresh())->pluck('rustdesk_id')->sort()->values()->all();
        $reachable = collect(reachableBy($policy, $user))->sort()->values()->all();
        expect($reachable)->toBe($visible, $name);
        $counts[$name] = count($reachable);
    }
    expect($counts)->toBe(['admin' => 13, 'owner' => 2, 'direct' => 3, 'team' => 4, 'grant' => 2, 'nothing' => 0]);
});

it('answers 304 until an assignment changes', function () {
    assignedOnly();
    $alice = User::factory()->create();
    $device = linkDevice('100000001');
    $etag = $this->getJson('/api/server/policy', linkHeaders())->headers->get('ETag');

    $this->getJson('/api/server/policy', linkHeaders() + ['If-None-Match' => $etag])->assertStatus(304);

    $device->update(['user_id' => $alice->id]);
    $this->getJson('/api/server/policy', linkHeaders() + ['If-None-Match' => $etag])->assertOk();
});

// ---- settings and diagnostics ---------------------------------------------------

it('saves the mode in settings and audits the change', function () {
    $admin = User::factory()->admin()->create();

    Livewire::actingAs($admin)->test(SettingsPage::class)
        ->assertSee('Assigned devices only')
        ->set('serverAccessMode', 'assigned')
        ->call('save')
        ->assertHasNoErrors();

    expect(ServerLink::mode())->toBe('assigned')
        ->and(ConsoleAudit::where('action', 'settings.server-access')->count())->toBe(1);
});

it('warns when the linked ID server does not check user access', function () {
    assignedOnly();
    $admin = User::factory()->admin()->create();
    expect(ServerLink::status()['ok'])->toBeFalse();

    // Linked and fresh, but it would let everyone reach every approved device.
    ServerLink::recordPull('cortendesk-server/1.5.1');
    $status = ServerLink::status();
    expect($status['ok'])->toBeFalse()
        ->and($status['note_code'])->toBe('no_user_access');
    Livewire::actingAs($admin)->test(SettingsPage::class)
        ->assertSee('The ID server is too old for assigned devices only.')
        ->assertDontSee('Needs CortenDesk Server 1.1.0 or later');
    $this->actingAs($admin)->get('/diagnostics')->assertOk()
        ->assertSee('Server access: assigned devices only.');

    ServerLink::recordPull(USER_ACCESS_AGENT);
    expect(ServerLink::status()['ok'])->toBeTrue();

    // The other modes need nothing from it.
    ServerLink::recordPull('cortendesk-server/1.5.1');
    Setting::put('server_access_mode', ServerLink::MODE_APPROVED);
    expect(ServerLink::status()['ok'])->toBeTrue();
});
