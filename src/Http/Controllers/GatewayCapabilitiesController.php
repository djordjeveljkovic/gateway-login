<?php

namespace GatewayLogin\Http\Controllers;

class GatewayCapabilitiesController
{
    public function __invoke()
    {
        abort_unless(config('gateway.enabled'), 404);

        return response()->json([
            'protocol' => 1,
            'revocation_webhook' => true,
            'app_id' => config('gateway.app_id'),
        ])->header('Cache-Control', 'no-store');
    }
}
