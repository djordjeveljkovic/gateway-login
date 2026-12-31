<?php

use Illuminate\Support\Facades\Route;
use GatewayLogin\Http\Controllers\GatewayCallbackController;

// The gateway always sends users to /gateway/callback on the app's address.
Route::middleware('web')
    ->get('/gateway/callback', GatewayCallbackController::class)
    ->name('gateway.callback');

// Server-to-server, authenticated by the gateway signature, outside the web session.
Route::post('/gateway/revoke', \GatewayLogin\Http\Controllers\GatewayRevokeController::class)
    ->name('gateway.revoke');

Route::get('/gateway/capabilities', \GatewayLogin\Http\Controllers\GatewayCapabilitiesController::class)
    ->name('gateway.capabilities');
