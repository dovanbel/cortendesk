<?php

namespace App\Services;

use App\Support\Label;
use App\Models\ClientToken;
use App\Models\Device;
use App\Models\DeviceShare;
use App\Models\Setting;
use App\Models\User;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;

/**
 * The console side of the link with CortenDesk Server (hbbs 1.1.0+), issues
 * #81, #82 and #76. hbbs pulls policy() every few seconds and enforces it;
 * it posts LAN addresses back. Wire contract: docs/server-link.md.
 */
class ServerLink
{
    public const MODE_OPEN = 'open';

    public const MODE_APPROVED = 'approved';

    /** Approved-only, and each user reaches only the devices they can see. */
    public const MODE_ASSIGNED = 'assigned';

    public const MODES = [self::MODE_OPEN, self::MODE_APPROVED, self::MODE_ASSIGNED];

    /** What hbbs puts in its User-Agent when it enforces MODE_ASSIGNED. */
    private const AGENT_USER_ACCESS = '(user-access)';

    /** Web client tickets live this long; the page mints a fresh one on load. */
    public const TICKET_TTL_SECONDS = 12 * 3600;

    /**
     * Share link tickets live this long, or until the link expires if that
     * is sooner. The share page gets a fresh one with every ping, so ending a
     * link stops new sessions within this time even from a page that ignores
     * the end signal.
     */
    public const SHARE_TICKET_TTL_SECONDS = 300;

    /** A pull older than this means hbbs is not following the console. */
    public const STALE_SECONDS = 60;

    private const PULL_CACHE_KEY = 'cortendesk:server-link:last-pull';

    public static function secret(): string
    {
        return (string) config('cortendesk.server_secret');
    }

    public static function configured(): bool
    {
        return self::secret() !== '';
    }

    /**
     * Approved-only mode: match signed-out initiators to a device by the IP
     * they registered from. Off by default. A shared public IP or a proxy
     * that rewrites source addresses makes every client behind it look alike,
     * so with it off only signed-in clients and the web client start sessions.
     */
    public static function ipMatch(): bool
    {
        return Setting::get('server_ip_match', '0') === '1';
    }

    public static function mode(): string
    {
        $mode = Setting::get('server_access_mode', self::MODE_OPEN);

        return in_array($mode, self::MODES, true) ? $mode : self::MODE_OPEN;
    }

    /**
     * What hbbs enforces. Approved means active and not in the recycle bin;
     * pending, recycled and unknown devices are simply absent. Access tokens
     * go out as sha256 hashes, keyed to the device they were issued to, so
     * hbbs can tell which device a signed-in client is.
     *
     * Assigned-only mode is sent as `approved` plus `user_access`, so an hbbs
     * too old to know the second still enforces the first instead of treating
     * an unknown mode as open.
     *
     * @return array{mode: string, allow: list<string>, incoming_only: list<string>, tokens: object, ip_match: bool, user_access?: true, token_users?: object, all_access?: list<string>, user_devices?: object}
     */
    public function policy(): array
    {
        $allow = [];
        $incomingOnly = [];
        $byOwner = [];
        $byGroup = [];
        $mode = self::mode();
        $assigned = $mode === self::MODE_ASSIGNED;

        Device::query()->approved()
            ->select(['id', 'rustdesk_id', 'can_initiate', 'user_id', 'device_group_id'])
            ->orderBy('id')
            ->chunk(2000, function ($devices) use (&$allow, &$incomingOnly, &$byOwner, &$byGroup, $assigned) {
                foreach ($devices as $device) {
                    if ($assigned && $device->user_id !== null) {
                        $byOwner[$device->user_id][] = $device->rustdesk_id;
                    }
                    if ($assigned && $device->device_group_id !== null) {
                        $byGroup[$device->device_group_id][] = $device->rustdesk_id;
                    }
                    if ($device->can_initiate) {
                        $allow[] = $device->rustdesk_id;
                    } else {
                        $incomingOnly[] = $device->rustdesk_id;
                    }
                }
            });

        $tokens = [];
        $tokenUsers = [];
        ClientToken::query()
            ->whereNotNull('device_id')->where('device_id', '!=', '')
            ->where(fn ($q) => $q->whereNull('expires_at')->orWhere('expires_at', '>', now()))
            ->orderBy('id')
            ->select(['id', 'token', 'device_id', 'user_id'])
            ->chunk(2000, function ($rows) use (&$tokens, &$tokenUsers) {
                foreach ($rows as $row) {
                    $hash = hash('sha256', $row->token);
                    $tokens[$hash] = (string) $row->device_id;
                    if ($row->user_id !== null) {
                        $tokenUsers[$hash] = (string) $row->user_id;
                    }
                }
            });
        ksort($tokens);
        ksort($tokenUsers);

        $policy = [
            'mode' => $assigned ? self::MODE_APPROVED : $mode,
            'allow' => $allow,
            'incoming_only' => $incomingOnly,
            'tokens' => (object) $tokens,
            // An address identifies a device, not a user.
            'ip_match' => ! $assigned && self::ipMatch(),
        ];

        return $assigned
            ? $policy + ['user_access' => true, 'token_users' => (object) $tokenUsers] + $this->userAccess($byOwner, $byGroup)
            : $policy;
    }

    /**
     * Which approved devices each active user may reach: the same rule as
     * Device::scopeVisibleTo(), resolved from devices already loaded instead
     * of one device query per user. A user missing here reaches nothing.
     *
     * @param  array<int, list<string>>  $byOwner  rustdesk ids by owner id
     * @param  array<int, list<string>>  $byGroup  rustdesk ids by device group id
     * @return array{all_access: list<string>, user_devices: object}
     */
    private function userAccess(array $byOwner, array $byGroup): array
    {
        $allAccess = [];
        $userDevices = [];
        $groupIds = User::accessibleDeviceGroupIdsByUser();

        foreach (User::query()->where('is_active', true)->orderBy('id')->select(['id', 'is_admin', 'oidc_status'])->lazy() as $user) {
            if ($user->isSsoPending()) {
                continue;
            }
            if ($user->seesAllDevices()) {
                $allAccess[] = (string) $user->id;

                continue;
            }
            $ids = $byOwner[$user->id] ?? [];
            foreach ($groupIds[$user->id] ?? [] as $groupId) {
                $ids = array_merge($ids, $byGroup[$groupId] ?? []);
            }
            if ($ids !== []) {
                $ids = array_values(array_unique($ids));
                // One order for one answer, or the ETag would change with it.
                sort($ids, SORT_STRING);
                $userDevices[$user->id] = $ids;
            }
        }

        return ['all_access' => $allAccess, 'user_devices' => (object) $userDevices];
    }

    /**
     * A ticket for the console's own web client, sent as the punch hole
     * token. hbbs checks the HMAC with the shared secret and lets the session
     * start; the target is still checked, in assigned-only mode against this
     * user's devices. Empty when the link is off.
     */
    public static function webTicket(User $user): string
    {
        if (! self::configured()) {
            return '';
        }

        return self::sign('cdw1.'.(time() + self::TICKET_TTL_SECONDS).'.web-'.$user->id);
    }

    /**
     * A ticket for a share link's viewer. Unlike webTicket() it names the
     * share's device (`cdw2`), and hbbs admits it for that device only: the
     * viewer has no account, so a ticket good for any device would let them
     * start sessions to every other device on the server. Needs CortenDesk
     * Server 1.5.0; older hbbs refuses it in approved-only mode.
     */
    public static function shareTicket(DeviceShare $share): string
    {
        if (! self::configured()) {
            return '';
        }
        $expiresAt = min(time() + self::SHARE_TICKET_TTL_SECONDS, $share->expires_at->getTimestamp());

        return self::sign('cdw2.'.$expiresAt.'.'.$share->device->rustdesk_id.'.share-'.$share->id);
    }

    private static function sign(string $signed): string
    {
        return $signed.'.'.hash_hmac('sha256', $signed, self::secret());
    }

    public static function recordPull(string $agent): void
    {
        Cache::forever(self::PULL_CACHE_KEY, [
            'at' => now()->toIso8601String(),
            'agent' => mb_substr($agent, 0, 80),
        ]);
    }

    /**
     * Link state for Settings and diagnostics. `ok` is null when there is
     * nothing to enforce and no link, false when something needs the link and
     * it is missing, stale, or to a server too old for assigned-only mode.
     *
     * @return array{configured: bool, last_pull_at: ?string, agent: ?string, fresh: bool, needed: bool, ok: ?bool, note: string}
     */
    public static function status(): array
    {
        $pull = Cache::get(self::PULL_CACHE_KEY);
        $at = is_array($pull) && is_string($pull['at'] ?? null) ? $pull['at'] : null;
        $fresh = $at !== null && Carbon::parse($at)->gt(now()->subSeconds(self::STALE_SECONDS));
        $mode = self::mode();
        $needed = $mode !== self::MODE_OPEN
            || Device::query()->approved()->where('can_initiate', false)->exists();
        $configured = self::configured();
        $unsupported = $mode === self::MODE_ASSIGNED && $fresh
            && ! str_contains((string) ($pull['agent'] ?? ''), self::AGENT_USER_ACCESS);

        $noteCode = match (true) {
            ! $configured => 'not_configured',
            $at === null => 'never_fetched',
            ! $fresh => 'stale',
            $unsupported => 'no_user_access',
            default => 'fresh',
        };
        $noteWhen = $at === null ? '' : Carbon::parse($at)->diffForHumans();
        $note = match ($noteCode) {
            'not_configured' => 'Not configured. Approved-only mode and incoming-only devices are not enforced.',
            'never_fetched' => 'Configured, but the ID server has never fetched the policy.',
            'stale' => 'The ID server last fetched the policy '.$noteWhen.'.',
            'no_user_access' => 'The ID server is too old for assigned devices only. It enforces approved devices only: every signed-in user can reach every approved device.',
            default => 'The ID server fetched the policy '.$noteWhen.'.',
        };

        return [
            'configured' => $configured,
            'last_pull_at' => $at,
            'agent' => is_array($pull) ? ($pull['agent'] ?? null) : null,
            'fresh' => $configured && $fresh,
            'needed' => $needed,
            'ok' => $configured && $fresh && ! $unsupported ? true : ($needed ? false : null),
            'note' => $note,
            'note_code' => $noteCode,
            'note_when' => $noteWhen,
        ];
    }

    /** The status note in the current language; the English note when the status carries no code. */
    public static function translatedNote(array $status): string
    {
        if (! isset($status['note_code'])) {
            return (string) ($status['note'] ?? '');
        }

        return Label::get('serverlink_note', $status['note_code'], (string) ($status['note'] ?? ''), ['when' => $status['note_when'] ?? '']);
    }
}
