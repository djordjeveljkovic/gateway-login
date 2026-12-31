<?php

namespace GatewayLogin;

use Illuminate\Contracts\Session\Session;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Throwable;

/**
 * Small helpers for app code:
 *   Gateway::user()    who came in through the gateway (null when the gateway is off)
 *   Gateway::loginUrl() where to send someone to log in again
 */
class Gateway
{
    /** @return array{sub: string, name: string, org: string, until: int}|null */
    public static function user(): ?array
    {
        $g = session('gateway');
        if (! is_array($g) || ($g['until'] ?? 0) <= now()->getTimestamp()) {
            return null;
        }

        return ['sub' => $g['sub'] ?? '', 'name' => $g['name'] ?? '', 'org' => $g['org'] ?? '', 'until' => $g['until']];
    }

    /**
     * Ask the gateway, at most every `recheck_seconds`, whether this login still has access.
     * False means it was revoked (or the device lost this app): end the session now instead
     * of when it would run out. If the gateway can't be reached the session carries on, so
     * an outage there doesn't throw everyone out.
     */
    public static function stillActive(Session $session): bool
    {
        $every = (int) config('gateway.recheck_seconds', 0);
        $g = $session->get('gateway');
        $now = now()->getTimestamp();
        if (isset($g['sub']) && RevocationStore::isRevoked($g['sub'])) {
            return false;
        }
        if ($every <= 0 || ! is_array($g) || empty($g['token']) || ($g['checked'] ?? 0) + $every > $now) {
            return true;
        }
        $g['checked'] = $now;
        $session->put('gateway', $g);

        $url = config('gateway.url').'/go/'.rawurlencode((string) config('gateway.app_id')).'/check';
        try {
            $response = Http::connectTimeout(2)->timeout(3)->acceptJson()->withToken($g['token'])->get($url);
        } catch (Throwable $e) {
            Log::warning('Gateway check failed: '.$e->getMessage());

            return true;
        }
        $active = $response->json('active');
        if (! $response->ok() || ! is_bool($active)) {
            Log::warning('Gateway check failed: HTTP '.$response->status());

            return true;
        }
        if (! $active) {
            return false;
        }
        // Access shortened on the phone: the session follows.
        $until = (int) $response->json('until');
        if ($until > 0 && $until < $g['until']) {
            $g['until'] = $until;
            $session->put('gateway', $g);
        }

        return true;
    }

    public static function loginUrl(?string $return = null): string
    {
        $url = config('gateway.url').'/go/'.rawurlencode((string) config('gateway.app_id'));
        if ($return !== null && $return !== '/' && strlen($return) <= 512) {
            $url .= '?return='.rawurlencode($return);
        }

        return $url;
    }
}
