<?php

use App\Contracts\Directory;
use App\Livewire\AccountProfile;
use App\Livewire\DirectorySettings;
use App\Livewire\SettingsPage;
use App\Livewire\TwoFactorSettings;
use App\Models\ClientToken;
use App\Models\ConsoleAudit;
use App\Models\LoginLog;
use App\Models\Setting;
use App\Models\User;
use App\Services\Directory\DirectoryConfig;
use App\Services\Directory\DirectoryImport;
use App\Services\Directory\DirectoryLogin;
use App\Services\Directory\DirectorySync;
use App\Services\Directory\DirectoryUnavailable;
use App\Services\Directory\DirectoryUser;
use App\Services\FleetDiagnostics;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Hash;
use Livewire\Livewire;

/*
 * Password sign-in against Active Directory, the limit on guesses, and the
 * sync that closes accounts. The directory itself is a stand-in here.
 */

class FakeDirectory implements Directory
{
    /** @var array<string, DirectoryUser> */
    public array $people = [];

    /** @var array<string, string> */
    public array $passwords = [];

    public ?string $down = null;

    public bool $expired = false;

    /** Passwords actually sent to the directory, each one counted by AD. */
    public int $asked = 0;

    public function add(string $name, array $attrs = []): void
    {
        $this->people[$name] = new DirectoryUser(...$attrs + [
            'id' => md5($name), 'username' => $name, 'dn' => "CN=$name,DC=ad,DC=example,DC=test", 'name' => ucfirst($name), 'email' => "$name@example.test",
        ]);
        $this->passwords[md5($name)] ??= "windows-$name";
    }

    private function answer(): void
    {
        if ($this->down !== null) {
            throw new DirectoryUnavailable($this->down);
        }
    }

    public function find(string $login): ?DirectoryUser
    {
        $this->answer();
        $name = strtolower(preg_replace('/^.*\\\\|@.*$/', '', trim($login)));

        return collect($this->people)->first(fn ($p) => $p->username === $name);
    }

    public function checkPassword(DirectoryUser $user, string $password): string
    {
        $this->answer();
        $this->asked++;

        return match (true) {
            $this->passwords[$user->id] !== $password => self::PASSWORD_WRONG,
            $this->expired => self::PASSWORD_EXPIRED,
            default => self::PASSWORD_OK,
        };
    }

    public function allowedUsers(): array
    {
        $this->answer();

        return array_values($this->people);
    }

    public function lockoutPolicy(): ?array
    {
        return ['threshold' => 5, 'minutes' => 30];
    }
}

function directory(bool $enabled = true): FakeDirectory
{
    $fake = new FakeDirectory;
    foreach (['alice', 'bob'] as $name) {
        $fake->add($name);
    }
    app()->instance(Directory::class, $fake);
    Setting::put('directory_enabled', $enabled ? '1' : '0');

    return $fake;
}

function webSignIn(string $name, string $password)
{
    return test()->post('/login', ['username' => $name, 'password' => $password]);
}

function appSignIn(string $name, string $password, string $device = '100000001')
{
    return test()->postJson('/api/login', ['username' => $name, 'password' => $password, 'id' => $device, 'uuid' => 'u', 'deviceInfo' => ['os' => 'windows', 'type' => 'client', 'name' => 'pc']]);
}

function adUser(string $name, array $attrs = []): User
{
    $user = User::factory()->create(['username' => $name]);
    $user->forceFill(['auth_provider' => 'ldap', 'directory_id' => md5($name)] + $attrs)->save();

    return $user;
}

// ---- signing in ------------------------------------------------------------------

it('signs in on the console and creates an ordinary account', function () {
    directory();

    webSignIn('alice', 'windows-alice')->assertRedirect(route('overview'));

    $user = User::where('username', 'alice')->sole();
    $this->assertAuthenticatedAs($user);
    expect($user->is_admin)->toBeFalse()
        ->and($user->isDirectoryUser())->toBeTrue()
        ->and($user->email)->toBe('alice@example.test')
        ->and($user->name)->toBe('Alice')
        ->and(Hash::check('windows-alice', $user->password))->toBeFalse();
});

it('signs in from the RustDesk client', function () {
    directory();

    $token = appSignIn('alice', 'windows-alice')->assertOk()->json('access_token');

    expect(ClientToken::where('token', $token)->sole()->user->username)->toBe('alice');
});

it('knows the same person however they write their name', function (string $login) {
    directory();
    $alice = adUser('alice');

    webSignIn($login, 'windows-alice');

    $this->assertAuthenticatedAs($alice);
    expect(User::count())->toBe(1);
})->with(['alice', 'ALICE', 'CORP\alice', 'alice@ad.example.test']);

it('refuses a wrong password, an unknown name and a closed account alike', function (string $name, string $password) {
    directory()->add('carol', ['disabled' => true]);
    app(Directory::class)->add('dave', ['expiresAt' => now()->subDay()->timestamp]);

    webSignIn($name, $password)->assertSessionHasErrors(['username' => 'Invalid username or password.']);
    appSignIn($name, $password)->assertExactJson(['error' => 'Wrong credentials']);

    $this->assertGuest();
    expect(ClientToken::count())->toBe(0)->and(User::count())->toBe(0);
})->with([['alice', 'nope'], ['nobody', 'x'], ['carol', 'windows-carol'], ['dave', 'windows-dave']]);

it('never sends an empty password to the directory', function () {
    $fake = directory();

    appSignIn('alice', '')->assertExactJson(['error' => 'Wrong credentials']);

    expect($fake->asked)->toBe(0)->and(app(DirectoryLogin::class)->attempt('alice', '')->user)->toBeNull();
});

it('says so when the Windows password has expired', function () {
    directory()->expired = true;

    expect(appSignIn('alice', 'windows-alice')->json('error'))->toContain('Your Windows password has expired');
    expect(appSignIn('alice', 'wrong')->json('error'))->toBe('Wrong credentials');
});

it('keeps local accounts local, whatever the directory says', function () {
    $fake = directory();
    $fake->add('admin');
    $admin = User::factory()->admin()->create(['username' => 'admin', 'password' => 'local-secret']);

    webSignIn('admin', 'windows-admin')->assertSessionHasErrors('username');
    $this->assertGuest();
    // The directory's admin must not become ours through another spelling.
    webSignIn('CORP\admin', 'windows-admin')->assertSessionHasErrors('username');
    $this->assertGuest();
    expect($admin->fresh()->auth_provider)->toBe('local');

    $fake->down = 'no route to host';
    webSignIn('admin', 'local-secret');
    $this->assertAuthenticatedAs($admin);
});

it('does not take over an SSO account with the same name', function () {
    directory();
    $user = User::factory()->create(['username' => 'alice']);
    $user->forceFill(['auth_provider' => 'oidc', 'oidc_iss' => 'i', 'oidc_sub' => 's'])->save();

    webSignIn('alice', 'windows-alice')->assertSessionHasErrors('username');
    webSignIn('CORP\alice', 'windows-alice')->assertSessionHasErrors('username');

    $this->assertGuest();
    expect($user->fresh()->directory_id)->toBeNull();
});

it('reports an unreachable directory without counting a wrong password', function () {
    directory()->down = 'timed out';

    foreach (range(1, 6) as $_) {
        webSignIn('alice', 'windows-alice')->assertSessionHasErrors(['username' => 'Sign-in with your Windows password is not available right now. Try again later.']);
    }
    app(Directory::class)->down = null;

    webSignIn('alice', 'windows-alice')->assertRedirect(route('overview'));
});

it('refuses directory accounts while the feature is off', function () {
    directory(enabled: false);
    adUser('alice')->forceFill(['password' => 'leftover-local'])->save();

    webSignIn('alice', 'windows-alice')->assertSessionHasErrors('username');
    webSignIn('alice', 'leftover-local')->assertSessionHasErrors('username');
    appSignIn('alice', 'leftover-local')->assertExactJson(['error' => 'Wrong credentials']);
    $this->assertGuest();
});

it('leaves an account an administrator disabled alone', function () {
    directory();
    $alice = adUser('alice', ['is_active' => false]);

    webSignIn('alice', 'windows-alice')->assertSessionHasErrors('username');

    $this->assertGuest();
    expect($alice->fresh()->is_active)->toBeFalse();
});

it('still asks for the two-step code', function () {
    directory();
    adUser('alice', ['totp_enabled' => true, 'totp_secret' => 'JBSWY3DPEHPK3PXP']);

    webSignIn('alice', 'windows-alice')->assertRedirect(route('login.2fa'));
    expect(appSignIn('alice', 'windows-alice')->json('tfa_type'))->toBe('tfa_check');

    $this->assertGuest();
    expect(ClientToken::count())->toBe(0);
});

it('follows a renamed person and refuses to share an email', function () {
    $fake = directory();
    $alice = adUser('alice');
    User::factory()->create(['email' => 'taken@example.test']);
    $fake->people['alice'] = new DirectoryUser(md5('alice'), 'alicia', 'CN=x', 'Alicia', 'taken@example.test');

    webSignIn('alicia', 'windows-alice');

    $this->assertAuthenticatedAs($alice);
    expect($alice->fresh()->username)->toBe('alicia')->and($alice->fresh()->email)->not->toBe('taken@example.test');
});

// ---- the limit on guesses ----------------------------------------------------------

it('stops asking the directory after three wrong passwords, across console, client and spellings', function () {
    $fake = directory();
    webSignIn('alice', 'a');
    appSignIn('CORP\alice', 'b');
    appSignIn('alice@ad.example.test', 'c');
    expect($fake->asked)->toBe(3);

    // From elsewhere too, and even with the right password.
    $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.9']);
    expect(appSignIn('alice', 'windows-alice')->json('error'))->toContain('Too many wrong passwords');
    webSignIn('ALICE', 'windows-alice')->assertSessionHasErrors('username');

    expect($fake->asked)->toBe(3);
    $this->assertGuest();

    // Other people are not affected.
    expect(appSignIn('bob', 'windows-bob')->json('access_token'))->not->toBeNull();
});

it('forgets wrong passwords only when the last one is old enough', function () {
    $fake = directory();
    appSignIn('alice', 'x');
    $this->travel(20)->minutes();
    appSignIn('alice', 'x');
    $this->travel(20)->minutes();
    appSignIn('alice', 'x');
    $this->travel(20)->minutes();
    appSignIn('alice', 'windows-alice');
    expect($fake->asked)->toBe(3);

    $this->travel(11)->minutes();
    expect(appSignIn('alice', 'windows-alice')->json('access_token'))->not->toBeNull();
});

it('starts the count again after a correct password', function () {
    $fake = directory();
    foreach (['x', 'x', 'windows-alice', 'x', 'x', 'windows-alice'] as $password) {
        $last = appSignIn('alice', $password);
    }

    expect($last->json('access_token'))->not->toBeNull()->and($fake->asked)->toBe(6);
});

// ---- closing accounts ----------------------------------------------------------------

it('closes accounts closed in the directory, and their sign-ins', function (Closure $close) {
    $fake = directory();
    $alice = adUser('alice');
    ClientToken::issue($alice, ['id' => '100000001']);
    $local = User::factory()->create(['username' => 'toto']);
    $close($fake);

    $this->artisan('cortendesk:directory-sync')->assertSuccessful();

    expect($alice->fresh()->is_active)->toBeFalse()
        ->and($alice->clientTokens()->count())->toBe(0)
        ->and($local->fresh()->is_active)->toBeTrue()
        ->and(ConsoleAudit::where('action', 'user.disable')->sole()->username)->toBe('system')
        ->and(DirectorySync::status()['ok'])->toBeTrue();
})->with([
    'disabled' => [fn (FakeDirectory $d) => $d->add('alice', ['disabled' => true])],
    'expired' => [fn (FakeDirectory $d) => $d->add('alice', ['expiresAt' => now()->subMinute()->timestamp])],
    'deleted or out of the groups' => [function (FakeDirectory $d) {
        unset($d->people['alice']);
    }],
    'recreated under the same name' => [fn (FakeDirectory $d) => $d->add('alice', ['id' => 'another'])],
]);

it('opens only what it closed itself', function () {
    $fake = directory();
    $alice = adUser('alice');
    $bob = adUser('bob');
    $fake->add('alice', ['disabled' => true]);
    $this->artisan('cortendesk:directory-sync');
    $bob->update(['is_active' => false]);
    $fake->add('alice');

    $this->artisan('cortendesk:directory-sync');
    expect($alice->fresh()->is_active)->toBeTrue()->and($bob->fresh()->is_active)->toBeFalse();

    // Closed by the sync, then enabled and disabled by an administrator.
    $fake->add('alice', ['disabled' => true]);
    $this->artisan('cortendesk:directory-sync');
    $alice->refresh()->update(['is_active' => true]);
    $alice->update(['is_active' => false]);
    $fake->add('alice');
    $this->artisan('cortendesk:directory-sync');
    expect($alice->fresh()->is_active)->toBeFalse();
});

it('changes nothing when the answer looks wrong', function (Closure $break) {
    $fake = directory();
    Setting::put('directory_max_disable', '1');
    $users = [adUser('alice'), adUser('bob')];
    $fake->add('zoe');
    $break($fake);

    $this->artisan('cortendesk:directory-sync')->assertFailed();

    foreach ($users as $user) {
        expect($user->fresh()->is_active)->toBeTrue();
    }
    expect(DirectorySync::status()['ok'])->toBeFalse();
})->with([
    'unreachable' => [function (FakeDirectory $d) {
        $d->down = 'timed out';
    }],
    'nobody at all' => [function (FakeDirectory $d) {
        $d->people = [];
        Setting::put('directory_max_disable', '100');
    }],
    'more than the limit' => [function (FakeDirectory $d) {
        unset($d->people['alice'], $d->people['bob']);
    }],
]);

it('shows without changing on a dry run, and goes past the limit when forced', function () {
    $fake = directory();
    Setting::put('directory_max_disable', '1');
    [$alice, $bob] = [adUser('alice'), adUser('bob')];
    $fake->add('zoe');
    unset($fake->people['alice']);
    $this->artisan('cortendesk:directory-sync --dry-run')->expectsOutputToContain('alice: would be disabled')->assertSuccessful();
    expect($alice->fresh()->is_active)->toBeTrue();

    unset($fake->people['bob']);
    $this->artisan('cortendesk:directory-sync --force')->assertSuccessful();
    expect($alice->fresh()->is_active)->toBeFalse()->and($bob->fresh()->is_active)->toBeFalse();
});

it('does nothing on a schedule while the feature is off', function () {
    directory(enabled: false)->people = [];
    $alice = adUser('alice');

    $this->artisan('cortendesk:directory-sync')->assertSuccessful();

    expect($alice->fresh()->is_active)->toBeTrue()->and(DirectorySync::status())->toBeNull();
});

// ---- linking existing accounts ----------------------------------------------------------

it('links an SSO account to the directory and keeps what it has', function () {
    directory();
    $alice = User::factory()->create(['username' => 'alice']);
    $alice->forceFill(['auth_provider' => 'oidc', 'oidc_iss' => 'i', 'oidc_sub' => 's', 'oidc_status' => 'active'])->save();
    linkDevice('100000001', ['user_id' => $alice->id]);

    $this->artisan('cortendesk:directory-link alice')->assertSuccessful();
    webSignIn('alice', 'windows-alice');

    $this->assertAuthenticatedAs($alice);
    expect($alice->fresh()->isSsoLinked())->toBeFalse()->and($alice->devices()->count())->toBe(1);
});

it('refuses links that would do harm', function () {
    directory();
    User::factory()->admin()->create(['username' => 'admin']);
    adUser('alice');
    User::factory()->create(['username' => 'other']);

    $this->artisan('cortendesk:directory-link admin --as=bob')->expectsOutputToContain('last local administrator')->assertFailed();
    $this->artisan('cortendesk:directory-link other --as=alice')->expectsOutputToContain('already linked')->assertFailed();
    $this->artisan('cortendesk:directory-link other --as=nobody')->assertFailed();
    $this->artisan('cortendesk:directory-link missing')->assertFailed();
});

// ---- account screens ----------------------------------------------------------------------

it('sends password changes to Windows and checks two-step changes with the directory', function () {
    directory();
    $alice = adUser('alice', ['totp_enabled' => true, 'totp_secret' => 'JBSWY3DPEHPK3PXP']);

    Livewire::actingAs($alice)->test(AccountProfile::class)
        ->assertSee('Change it in Windows.')
        ->set('currentPassword', 'windows-alice')->set('password', 'new-password')->set('passwordConfirmation', 'new-password')
        ->call('updatePassword')->assertHasErrors('currentPassword');

    Livewire::actingAs($alice)->test(TwoFactorSettings::class)
        ->set('disablePassword', 'wrong')->call('disable')->assertHasErrors('disablePassword');
    expect($alice->fresh()->totp_enabled)->toBeTrue();
    Livewire::actingAs($alice)->test(TwoFactorSettings::class)
        ->set('disablePassword', 'windows-alice')->call('disable')->assertHasNoErrors();
    expect($alice->fresh()->totp_enabled)->toBeFalse();
});

// ---- settings --------------------------------------------------------------------------------

function directoryForm()
{
    return Livewire::actingAs(User::factory()->admin()->create())->test(DirectorySettings::class)
        ->set('enabled', true)->set('servers', 'ldaps://dc1.example.test ldaps://dc2.example.test:636')
        ->set('baseDn', 'DC=ad,DC=example,DC=test')->set('bindUser', 'svc@example.test')->set('bindPassword', 'service-secret')
        ->set('groups', "office-users\nfreelancers");
}

it('saves the settings and never shows the service password again', function () {
    directoryForm()->call('save')->assertHasNoErrors()->assertSet('bindPassword', '');

    expect(DirectoryConfig::enabled())->toBeTrue()
        ->and(DirectoryConfig::servers())->toBe(['ldaps://dc1.example.test', 'ldaps://dc2.example.test:636'])
        ->and(DirectoryConfig::groups())->toBe(['office-users', 'freelancers'])
        ->and(DirectoryConfig::bindPassword())->toBe('service-secret')
        ->and(Setting::get('directory_bind_password'))->not->toContain('service-secret')
        ->and(Crypt::decryptString(Setting::get('directory_bind_password')))->toBe('service-secret');

    $again = Livewire::actingAs(User::factory()->admin()->create())->test(DirectorySettings::class);
    expect($again->html())->not->toContain('service-secret');
    $again->call('save')->assertHasNoErrors();
    expect(DirectoryConfig::bindPassword())->toBe('service-secret');
});

it('refuses unencrypted servers, bad certificates and missing fields', function () {
    foreach (['ldap://dc1.example.test', 'dc1.example.test', 'ldaps://dc1.example.test ldap://dc2.example.test'] as $servers) {
        directoryForm()->set('servers', $servers)->call('save')->assertHasErrors('servers');
    }
    directoryForm()->set('caCertificate', 'not a certificate')->call('save')->assertHasErrors('caCertificate');
    directoryForm()->set('bindPassword', '')->call('save')->assertHasErrors('bindPassword');
    directoryForm()->set('groups', '')->call('save')->assertHasErrors('groups');
    expect(DirectoryConfig::enabled())->toBeFalse();
});

it('compares its limit with the domain lockout policy', function () {
    directory();
    directoryForm()->call('save')->call('test')
        ->assertSee('2 people may sign in')
        ->assertSet('testResult.1.ok', true);
    directoryForm()->set('maxFailures', 5)->call('save')->call('test')->assertSet('testResult.1.ok', false);
    directoryForm()->set('failureMinutes', 29)->call('save')->call('test')->assertSet('testResult.1.ok', false);

    app(Directory::class)->down = 'no route to host';
    directoryForm()->call('save')->call('test')->assertSee('no route to host');
});

it('is for administrators only', function () {
    $user = User::factory()->create();

    Livewire::actingAs($user)->test(DirectorySettings::class)->assertForbidden();
    Livewire::actingAs(User::factory()->admin()->create())->test(SettingsPage::class)->assertSee('Sign in with Active Directory passwords');
});

it('shows on the diagnostics page only while it is on, without error details in the export', function () {
    $admin = User::factory()->admin()->create();
    $this->actingAs($admin)->get('/diagnostics')->assertOk()->assertDontSee('Active Directory');

    directory()->down = 'group "secret-group" not found';
    $this->artisan('cortendesk:directory-sync');
    $this->actingAs($admin)->get('/diagnostics')->assertOk()->assertSee('Active Directory')->assertSee('secret-group');
    expect(json_encode(app(FleetDiagnostics::class)->sanitized()))->not->toContain('secret-group');
});

it('writes why a sign-in failed to the login log', function () {
    directory();
    webSignIn('nobody', 'x');

    expect(LoginLog::latest('id')->first()->note)->toBe('not in an allowed directory group');
});

function importPeople(?User $as = null)
{
    return Livewire::actingAs($as ?? User::factory()->admin()->create())->test(DirectorySettings::class)->call('importPeople');
}

it('imports everyone who may sign in, ready for devices to be assigned', function () {
    $fake = directory();
    $fake->add('carol', ['disabled' => true]);
    $fake->add('dave', ['expiresAt' => now()->subDay()->timestamp]);

    importPeople()->assertSee('Accounts created: 2. Already had one: 0.');

    $alice = User::firstWhere('username', 'alice');
    expect($alice->isDirectoryUser())->toBeTrue()
        ->and($alice->directory_id)->toBe(md5('alice'))
        ->and([$alice->is_admin, $alice->is_active, $alice->name, $alice->email])->toBe([false, true, 'Alice', 'alice@example.test'])
        ->and(User::whereIn('username', ['carol', 'dave'])->exists())->toBeFalse()
        ->and(ConsoleAudit::where('action', 'user.create')->count())->toBe(2)
        ->and($fake->asked)->toBe(0);

    // The imported account is the one the person then signs in to.
    linkDevice('100000001', ['user_id' => $alice->id]);
    $token = appSignIn('alice', 'windows-alice', '100000002')->assertOk()->json('access_token');
    expect(User::where('username', 'alice')->count())->toBe(1)
        ->and($this->getJson('/api/peers?current=1&pageSize=100', ['Authorization' => "Bearer $token"])->json('data.0.id'))->toBe('100000001');
});

it('leaves existing accounts alone when it imports, also the second time', function () {
    $fake = directory();
    $local = User::factory()->create(['username' => 'Bob', 'name' => 'Local Bob']);
    webSignIn('alice', 'windows-alice');
    auth()->logout();
    User::firstWhere('username', 'alice')->update(['is_active' => false]);

    foreach ([1, 2] as $time) {
        importPeople()->assertSee('Accounts created: 0. Already had one: 1.')->assertSee('bob')->assertSee('cortendesk:directory-link');
    }

    expect($local->fresh()->auth_provider)->toBe('local')
        ->and($local->fresh()->name)->toBe('Local Bob')
        ->and(Hash::check('password', $local->fresh()->password))->toBeTrue()
        ->and(User::firstWhere('username', 'alice')->is_active)->toBeFalse();
});

it('hashes one unusable password for a whole import, and accepts it nowhere', function () {
    $fake = directory();
    foreach (range(1, 60) as $i) {
        $fake->add("person$i");
    }
    $result = app(DirectoryImport::class)->run();

    $imported = User::where('auth_provider', User::PROVIDER_DIRECTORY);
    expect($result['created'])->toHaveCount(62)
        ->and($imported->distinct()->count('password'))->toBe(1);
    appSignIn('person7', $imported->first()->password)->assertJsonMissing(['type' => 'access_token']);
});

it('imports nothing while the directory is off, away, or for anyone but an administrator', function () {
    directory(enabled: false);
    importPeople()->assertSet('importResult', []);
    expect(User::where('auth_provider', User::PROVIDER_DIRECTORY)->exists())->toBeFalse();

    directory()->down = 'no route to host';
    importPeople()->assertSee('no route to host');
    expect(User::where('auth_provider', User::PROVIDER_DIRECTORY)->exists())->toBeFalse();

    directory();
    $page = Livewire::actingAs($admin = User::factory()->admin()->create())->test(DirectorySettings::class);
    $admin->forceFill(['is_admin' => false])->save();
    $page->call('importPeople')->assertForbidden();
    expect(User::where('auth_provider', User::PROVIDER_DIRECTORY)->exists())->toBeFalse();
});
