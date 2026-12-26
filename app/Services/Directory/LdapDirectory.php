<?php

namespace App\Services\Directory;

use App\Contracts\Directory;
use LDAP\Connection;
use LDAP\Result;
use Throwable;

/**
 * Active Directory over LDAPS, read only. A person's password is checked the
 * way AD intends: by signing in (binding) as that person.
 */
class LdapDirectory implements Directory
{
    private const CONNECT_SECONDS = 5;

    private const SEARCH_SECONDS = 15;

    private const PAGE_SIZE = 500;

    private const INVALID_CREDENTIALS = 49;

    /** "Member of this group, directly or through another group". */
    private const IN_CHAIN = '1.2.840.113556.1.4.1941';

    /** AD's reasons for refusing a correct password: expired, or must be changed first. */
    private const PASSWORD_EXPIRED_CODES = ['532', '773'];

    private const ACCOUNT_DISABLED = 0x2;

    private const ATTRIBUTES = ['objectGUID', 'sAMAccountName', 'displayName', 'mail', 'userAccountControl', 'accountExpires'];

    private ?Connection $connection = null;

    /** @var list<string>|null */
    private ?array $groupDns = null;

    public function find(string $login): ?DirectoryUser
    {
        $login = trim($login);
        if ($login === '' || mb_strlen($login) > 256) {
            return null;
        }

        // DOMAIN\alice: only one domain is configured, so the prefix adds nothing.
        $name = str_contains($login, '\\') ? substr($login, strrpos($login, '\\') + 1) : $login;
        $names = '(sAMAccountName='.self::escape($name).')';

        if (str_contains($login, '@')) {
            [$local, $domain] = [substr($login, 0, strrpos($login, '@')), substr($login, strrpos($login, '@') + 1)];
            $names = '(userPrincipalName='.self::escape($login).')';
            // AD also accepts account@domain when no such name is stored.
            if (strcasecmp($domain, self::domainOf(DirectoryConfig::baseDn())) === 0) {
                $names = "(|$names(sAMAccountName=".self::escape($local).'))';
            }
        }

        $found = $this->users($names);

        // Two people answering to one name: let neither in rather than guess.
        return count($found) === 1 ? $found[0] : null;
    }

    public function checkPassword(DirectoryUser $user, #[\SensitiveParameter] string $password): string
    {
        // LDAP answers "yes" to a name with an empty password, meaning
        // "signed in as nobody". It must never get that far.
        if ($password === '' || $user->dn === '' || str_contains($password, "\0")) {
            return self::PASSWORD_WRONG;
        }

        $connection = $this->open();
        if (@ldap_bind($connection, $user->dn, $password)) {
            @ldap_unbind($connection);

            return self::PASSWORD_OK;
        }

        if (ldap_errno($connection) !== self::INVALID_CREDENTIALS) {
            throw $this->failure($connection, 'password check');
        }

        ldap_get_option($connection, LDAP_OPT_DIAGNOSTIC_MESSAGE, $detail);

        return preg_match('/\bdata ([0-9a-f]+)/i', (string) $detail, $m) && in_array(strtolower($m[1]), self::PASSWORD_EXPIRED_CODES, true)
            ? self::PASSWORD_EXPIRED
            : self::PASSWORD_WRONG;
    }

    public function allowedUsers(): array
    {
        return $this->users('');
    }

    public function lockoutPolicy(): ?array
    {
        $connection = $this->service();
        $root = $this->entries($connection, @ldap_read($connection, '', '(objectClass=*)', ['defaultNamingContext']));
        $domain = $root[0]['defaultnamingcontext'][0] ?? null;
        if ($domain === null) {
            return null;
        }

        $policy = $this->entries($connection, @ldap_read($connection, $domain, '(objectClass=*)', ['lockoutThreshold', 'lockOutObservationWindow']))[0] ?? [];
        if (! isset($policy['lockoutthreshold'][0])) {
            return null;
        }

        return [
            'threshold' => (int) $policy['lockoutthreshold'][0],
            // Stored as a negative count of 100-nanosecond steps.
            'minutes' => (int) ceil(abs((float) ($policy['lockoutobservationwindow'][0] ?? 0)) / 600_000_000),
        ];
    }

    /** @return list<DirectoryUser> members of the allowed groups matching the extra filter */
    private function users(string $extra): array
    {
        $connection = $this->service();
        $groups = implode('', array_map(
            fn (string $dn) => '(memberOf:'.self::IN_CHAIN.':='.self::escape($dn).')',
            $this->groupDns($connection),
        ));
        $filter = "(&(objectCategory=person)(objectClass=user)$extra(|$groups))";

        return array_values(array_filter(array_map(
            self::toUser(...),
            $this->search($connection, $filter, self::ATTRIBUTES),
        )));
    }

    /** @return list<string> */
    private function groupDns(Connection $connection): array
    {
        if ($this->groupDns !== null) {
            return $this->groupDns;
        }

        $dns = [];
        foreach (DirectoryConfig::groups() as $group) {
            $value = self::escape($group);
            $found = $this->search($connection, "(&(objectCategory=group)(|(sAMAccountName=$value)(distinguishedName=$value)))", ['sAMAccountName']);
            // A misspelt or deleted group must be noticed, not read as empty.
            if (count($found) !== 1) {
                throw new DirectoryUnavailable("group \"$group\" not found");
            }
            $dns[] = $found[0]['dn'];
        }
        if ($dns === []) {
            throw new DirectoryUnavailable('no allowed groups are set');
        }

        return $this->groupDns = $dns;
    }

    /** @return list<array<string, mixed>> */
    private function search(Connection $connection, string $filter, array $attributes): array
    {
        $entries = [];
        $cookie = '';

        do {
            $result = @ldap_search($connection, DirectoryConfig::baseDn(), $filter, $attributes, 0, -1, self::SEARCH_SECONDS, LDAP_DEREF_NEVER, [
                ['oid' => LDAP_CONTROL_PAGEDRESULTS, 'iscritical' => true, 'value' => ['size' => self::PAGE_SIZE, 'cookie' => $cookie]],
            ]);
            $entries = array_merge($entries, $this->entries($connection, $result, $controls));
            $cookie = $controls[LDAP_CONTROL_PAGEDRESULTS]['value']['cookie'] ?? '';
        } while ($cookie !== '');

        return $entries;
    }

    /**
     * The entries of a complete answer. A partial one (a size or time limit)
     * throws: to the sync, a missing person looks like one who left.
     *
     * @return list<array<string, mixed>>
     */
    private function entries(Connection $connection, mixed $result, ?array &$controls = null): array
    {
        $controls = [];
        if (! $result instanceof Result
            || ! @ldap_parse_result($connection, $result, $code, $dn, $error, $referrals, $controls)
            || $code !== 0) {
            throw $this->failure($connection, 'search');
        }

        $entries = ldap_get_entries($connection, $result);
        if ($entries === false) {
            throw $this->failure($connection, 'search');
        }
        unset($entries['count']);

        return array_values($entries);
    }

    /** A connection signed in as the read-only service account. */
    private function service(): Connection
    {
        if ($this->connection !== null) {
            return $this->connection;
        }

        $user = DirectoryConfig::bindUser();
        $password = DirectoryConfig::bindPassword();
        if ($user === '' || $password === '' || DirectoryConfig::baseDn() === '') {
            throw new DirectoryUnavailable('the service account or base DN is not set');
        }

        $connection = $this->open();
        if (! @ldap_bind($connection, $user, $password)) {
            throw $this->failure($connection, 'service account sign-in');
        }

        return $this->connection = $connection;
    }

    private function open(): Connection
    {
        if (! extension_loaded('ldap')) {
            throw new DirectoryUnavailable('PHP has no ldap extension');
        }
        $servers = DirectoryConfig::servers();
        if ($servers === [] || array_filter($servers, fn (string $s) => ! DirectoryConfig::isServerAddress($s)) !== []) {
            throw new DirectoryUnavailable('no ldaps:// server is set');
        }

        // OpenLDAP reads these when the TLS connection is made, and only from
        // the process-wide options.
        ldap_set_option(null, LDAP_OPT_X_TLS_REQUIRE_CERT, LDAP_OPT_X_TLS_DEMAND);
        ldap_set_option(null, LDAP_OPT_X_TLS_CACERTFILE, $this->caFile());

        $connection = ldap_connect(implode(' ', $servers));
        if ($connection === false) {
            throw new DirectoryUnavailable('the server address is not valid');
        }
        ldap_set_option($connection, LDAP_OPT_PROTOCOL_VERSION, 3);
        ldap_set_option($connection, LDAP_OPT_REFERRALS, 0);
        ldap_set_option($connection, LDAP_OPT_NETWORK_TIMEOUT, self::CONNECT_SECONDS);
        ldap_set_option($connection, LDAP_OPT_TIMEOUT, self::SEARCH_SECONDS);

        return $connection;
    }

    /** OpenLDAP takes the certificates as a file. Named by content, so a new one is a new file. */
    private function caFile(): string
    {
        $pem = DirectoryConfig::caCertificate();
        if ($pem === '') {
            return openssl_get_cert_locations()['default_cert_file'];
        }

        $path = storage_path('framework/cache/directory-ca-'.hash('sha256', $pem).'.pem');
        if (@file_get_contents($path) !== $pem) {
            try {
                file_put_contents($path, $pem, LOCK_EX);
            } catch (Throwable) {
                throw new DirectoryUnavailable('the certificate could not be written to storage');
            }
        }

        return $path;
    }

    private function failure(Connection $connection, string $step): DirectoryUnavailable
    {
        ldap_get_option($connection, LDAP_OPT_DIAGNOSTIC_MESSAGE, $detail);
        $detail = trim((string) $detail);

        return new DirectoryUnavailable("$step: ".ldap_error($connection).($detail !== '' ? " ($detail)" : ''));
    }

    private static function toUser(array $entry): ?DirectoryUser
    {
        $guid = $entry['objectguid'][0] ?? '';
        $username = $entry['samaccountname'][0] ?? '';
        if ($guid === '' || $username === '') {
            return null;
        }

        // 0 and the largest 64-bit number both mean "never"; anything else
        // counts 100-nanosecond steps since 1601.
        $expires = (int) ($entry['accountexpires'][0] ?? 0);

        return new DirectoryUser(
            id: bin2hex($guid),
            username: mb_strtolower($username),
            dn: $entry['dn'],
            name: trim((string) ($entry['displayname'][0] ?? '')),
            email: mb_strtolower(trim((string) ($entry['mail'][0] ?? ''))),
            // No flags readable means no way to tell it is open.
            disabled: ((int) ($entry['useraccountcontrol'][0] ?? self::ACCOUNT_DISABLED) & self::ACCOUNT_DISABLED) !== 0,
            expiresAt: $expires === 0 || $expires === PHP_INT_MAX ? null : intdiv($expires, 10_000_000) - 11_644_473_600,
        );
    }

    /** DC=ad,DC=example,DC=com -> ad.example.com */
    private static function domainOf(string $dn): string
    {
        preg_match_all('/(?:^|,)\s*DC=([^,]+)/i', $dn, $m);

        return implode('.', $m[1]);
    }

    private static function escape(string $value): string
    {
        return ldap_escape($value, '', LDAP_ESCAPE_FILTER);
    }
}
