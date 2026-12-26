<?php

namespace App\Livewire;

use App\Contracts\Directory;
use App\Models\ConsoleAudit;
use App\Models\Setting;
use App\Services\Directory\DirectoryConfig;
use App\Services\Directory\DirectoryImport;
use App\Services\Directory\DirectorySync;
use App\Services\Directory\DirectoryUnavailable;
use Illuminate\Support\Facades\Crypt;
use Illuminate\View\View;
use Livewire\Component;

/**
 * Settings -> SSO -> Active Directory. Administrators only, not the `setting`
 * role: whoever picks the directory decides whose passwords are accepted.
 */
class DirectorySettings extends Component
{
    public bool $enabled = false;

    public string $servers = '';

    public string $caCertificate = '';

    public string $baseDn = '';

    public string $bindUser = '';

    /** Write-only: never sent back to the browser. */
    public string $bindPassword = '';

    public bool $bindPasswordSet = false;

    public string $groups = '';

    public int $maxFailures = DirectoryConfig::DEFAULT_MAX_FAILURES;

    public int $failureMinutes = DirectoryConfig::DEFAULT_FAILURE_MINUTES;

    public int $maxDisable = DirectoryConfig::DEFAULT_MAX_DISABLE;

    public bool $saved = false;

    /** @var list<array{ok: bool, text: string}> */
    public array $testResult = [];

    /** @var list<array{ok: bool, text: string}> */
    public array $importResult = [];

    public function mount(): void
    {
        $this->authorizeAdmin();

        $this->enabled = DirectoryConfig::enabled();
        $this->servers = implode(' ', DirectoryConfig::servers());
        $this->caCertificate = DirectoryConfig::caCertificate();
        $this->baseDn = DirectoryConfig::baseDn();
        $this->bindUser = DirectoryConfig::bindUser();
        $this->bindPasswordSet = DirectoryConfig::bindPassword() !== '';
        $this->groups = implode("\n", DirectoryConfig::groups());
        $this->maxFailures = DirectoryConfig::maxFailures();
        $this->failureMinutes = DirectoryConfig::failureMinutes();
        $this->maxDisable = DirectoryConfig::maxDisable();
    }

    public function save(): void
    {
        $this->authorizeAdmin();
        $this->saved = false;
        $this->testResult = [];
        $this->importResult = [];

        $needed = $this->enabled ? 'required' : 'nullable';
        $this->validate([
            'servers' => [$needed, 'string', 'max:1000', function (string $attribute, mixed $value, \Closure $fail) {
                foreach (DirectoryConfig::words((string) $value) as $server) {
                    if (! DirectoryConfig::isServerAddress($server)) {
                        $fail(__('directory.servers_rule'));

                        return;
                    }
                }
            }],
            'caCertificate' => ['nullable', 'string', 'max:50000', function (string $attribute, mixed $value, \Closure $fail) {
                if (trim((string) $value) !== '' && @openssl_x509_read((string) $value) === false) {
                    $fail(__('directory.ca_rule'));
                }
            }],
            'baseDn' => [$needed, 'string', 'max:500', 'regex:/DC=/i'],
            'bindUser' => [$needed, 'string', 'max:500'],
            'bindPassword' => [$this->enabled && ! $this->bindPasswordSet ? 'required' : 'nullable', 'string', 'max:500'],
            'groups' => [$needed, 'string', 'max:5000'],
            'maxFailures' => ['required', 'integer', 'min:1', 'max:50'],
            'failureMinutes' => ['required', 'integer', 'min:1', 'max:1440'],
            'maxDisable' => ['required', 'integer', 'min:1', 'max:100000'],
        ]);

        Setting::put('directory_enabled', $this->enabled ? '1' : '0');
        Setting::put('directory_servers', implode(' ', DirectoryConfig::words($this->servers)));
        Setting::put('directory_ca_certificate', trim($this->caCertificate));
        Setting::put('directory_base_dn', trim($this->baseDn));
        Setting::put('directory_bind_user', trim($this->bindUser));
        Setting::put('directory_groups', trim($this->groups));
        Setting::put('directory_max_failures', (string) $this->maxFailures);
        Setting::put('directory_failure_minutes', (string) $this->failureMinutes);
        Setting::put('directory_max_disable', (string) $this->maxDisable);
        if ($this->bindPassword !== '') {
            Setting::put('directory_bind_password', Crypt::encryptString($this->bindPassword));
            $this->bindPassword = '';
            $this->bindPasswordSet = true;
        }

        ConsoleAudit::record('settings.directory', 'Active Directory sign-in '.($this->enabled ? 'on' : 'off').', settings saved', 'settings', null);
        $this->saved = true;
    }

    /** Create the accounts of everyone in the allowed groups who has none yet. */
    public function importPeople(DirectoryImport $import): void
    {
        $this->authorizeAdmin();
        $this->saved = false;
        $this->testResult = [];
        $this->importResult = [];
        if (! DirectoryConfig::enabled()) {
            return;
        }

        try {
            $result = $import->run();
        } catch (DirectoryUnavailable $e) {
            $this->importResult[] = ['ok' => false, 'text' => __('directory.test_failed', ['error' => $e->getMessage()])];

            return;
        }

        $this->importResult[] = ['ok' => true, 'text' => __('directory.import_done', ['created' => count($result['created']), 'existing' => $result['existing']])];
        if ($result['taken'] !== []) {
            $names = implode(', ', array_slice($result['taken'], 0, 20)).(count($result['taken']) > 20 ? ', …' : '');
            $this->importResult[] = ['ok' => false, 'text' => __('directory.import_taken', ['names' => $names])];
        }
    }

    /** Try the saved settings: reach the server, read the groups, compare the lockout limits. */
    public function test(): void
    {
        $this->authorizeAdmin();
        $this->saved = false;
        $this->testResult = [];
        $this->importResult = [];
        $directory = app(Directory::class);

        try {
            $users = $directory->allowedUsers();
            $open = count(array_filter($users, fn ($user) => $user->isOpen()));
            $this->testResult[] = ['ok' => $open > 0, 'text' => __('directory.test_users', ['open' => $open, 'closed' => count($users) - $open])];

            $this->testResult[] = self::compareLockout($directory->lockoutPolicy());
        } catch (DirectoryUnavailable $e) {
            $this->testResult[] = ['ok' => false, 'text' => __('directory.test_failed', ['error' => $e->getMessage()])];
        }
    }

    /**
     * Guesses made here must not be able to lock a Windows account: fewer than
     * the domain allows, and forgotten no sooner than the domain forgets them.
     *
     * @param  array{threshold: int, minutes: int}|null  $policy
     * @return array{ok: bool, text: string}
     */
    private static function compareLockout(?array $policy): array
    {
        if ($policy === null) {
            return ['ok' => false, 'text' => __('directory.lockout_unknown')];
        }
        if ($policy['threshold'] === 0) {
            return ['ok' => true, 'text' => __('directory.lockout_none')];
        }

        return [
            'ok' => DirectoryConfig::maxFailures() < $policy['threshold'] && DirectoryConfig::failureMinutes() >= $policy['minutes'],
            'text' => __('directory.lockout_policy', [
                'threshold' => $policy['threshold'], 'minutes' => $policy['minutes'],
                'ours' => DirectoryConfig::maxFailures(), 'our_minutes' => DirectoryConfig::failureMinutes(),
            ]),
        ];
    }

    private function authorizeAdmin(): void
    {
        abort_unless((bool) auth()->user()?->is_admin, 403);
    }

    public function render(): View
    {
        return view('livewire.directory-settings', ['sync' => DirectorySync::status(), 'active' => DirectoryConfig::enabled()]);
    }
}
