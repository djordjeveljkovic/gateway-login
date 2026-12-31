<?php

namespace GatewayLogin\Http\Controllers;

use GatewayLogin\RevocationStore;
use Illuminate\Http\Request;

class GatewayRevokeController
{
    public function __invoke(Request $request)
    {
        abort_unless(config('gateway.enabled'), 404);
        $body = $request->getContent();
        $key = base64_decode((string) config('gateway.public_key'), true);
        $sig = base64_decode((string) $request->header('X-Gateway-Signature'), true);
        abort_unless(strlen($body) <= 4096 && is_string($key) && strlen($key) === SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES
            && is_string($sig) && strlen($sig) === SODIUM_CRYPTO_SIGN_BYTES
            && sodium_crypto_sign_verify_detached($sig, "gateway-revoke-v1\n".$body, $key), 403);

        $event = json_decode($body, true);
        $issuer = config('gateway.issuer');
        abort_unless(($event['event'] ?? null) === 'device.revoked'
            && ($event['aud'] ?? null) === config('gateway.app_id')
            && ($issuer === null || $issuer === '' || ($event['iss'] ?? null) === $issuer)
            && is_string($event['sub'] ?? null) && $event['sub'] !== ''
            && is_int($event['iat'] ?? null) && abs(now()->getTimestamp() - $event['iat']) <= 120, 403);

        // Device IDs are never reused. Repeated delivery can safely refresh this marker.
        abort_unless(RevocationStore::revoke($event['sub']), 503);

        return response()->noContent();
    }
}
