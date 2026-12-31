<?php

namespace GatewayLogin\Tests;

use Illuminate\Auth\GenericUser;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request as ClientRequest;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use Orchestra\Testbench\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use GatewayLogin\Events\GatewayLogin;
use GatewayLogin\Events\GatewayLoginRefused;
use GatewayLogin\Gateway;
use GatewayLogin\GatewayServiceProvider;
use GatewayLogin\RevocationStore;
use Illuminate\Filesystem\Filesystem;

/**
 * The gateway signs a one-time token with Ed25519 after the device logs in; these
 * tests play the gateway's part with a key pair made here.
 */
class GatewayLoginTest extends TestCase
{
    private static ?string $pair = null;

    protected function getPackageProviders($app): array
    {
        return [GatewayServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set([
            'app.key' => 'base64:'.base64_encode(str_repeat('k', 32)),
            'app.url' => 'https://obuka.example.com',
            'cache.default' => 'file',
            'session.driver' => 'file',
            'gateway.enabled' => true,
            'gateway.url' => 'https://login.example.com',
            'gateway.app_id' => 'main',
            'gateway.public_key' => base64_encode(sodium_crypto_sign_publickey(self::pair())),
            'gateway.issuer' => 'Prosoft apps',
            'gateway.session_hours' => 4,
        ]);
    }

    protected function defineRoutes($router): void
    {
        // A typical app: a login page for guests, the rest behind its own auth.
        Route::middleware('web')->group(function () {
            Route::get('/', fn () => 'home');
            Route::get('/login', fn () => 'login form')->name('login');
            Route::post('/login', fn () => 'logged in');
            Route::get('/up', fn () => 'up');
            Route::get('/dashboard', fn () => 'dashboard')->middleware('auth');
            Route::get('/dashboard/registranti', fn () => 'list')->middleware('auth');
            Route::get('/who', fn () => json_encode(Gateway::user()));
        });
        Route::get('/api/ping', fn () => 'pong');
    }

    private string $testStorage;

    protected function tearDown(): void
    {
        if (isset($this->testStorage)) {
            (new Filesystem)->deleteDirectory($this->testStorage);
        }
        parent::tearDown();
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->testStorage = sys_get_temp_dir().'/gateway-login-'.bin2hex(random_bytes(12));
        $this->app->useStoragePath($this->testStorage);
        $this->app['cache']->flush();
        // No test talks to a real gateway; each one fakes the answers it needs.
        Http::preventStrayRequests();
    }

    private static function pair(): string
    {
        return self::$pair ??= sodium_crypto_sign_keypair();
    }

    private static function b64url(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    private static function token(array $overrides = [], ?string $secret = null): string
    {
        $now = now()->getTimestamp();
        $claims = array_merge([
            'iss' => 'Prosoft apps', 'aud' => 'main', 'sub' => 'dev-1', 'name' => 'Pera Perić', 'org' => 'Firma doo',
            'iat' => $now, 'exp' => $now + 60, 'access_until' => $now + 30 * 86400, 'jti' => bin2hex(random_bytes(16)),
        ], $overrides);
        $input = self::b64url('{"alg":"EdDSA","typ":"JWT"}').'.'.self::b64url(json_encode($claims));

        return $input.'.'.self::b64url(sodium_crypto_sign_detached($input, $secret ?? sodium_crypto_sign_secretkey(self::pair())));
    }

    public function test_disabled_gateway_changes_nothing(): void
    {
        config(['gateway.enabled' => false]);
        $this->get('/login')->assertOk();
        $this->get('/gateway/callback?token=x')->assertNotFound();
    }

    public function test_visitors_are_sent_to_the_gateway_login_page_included(): void
    {
        $this->get('/login')->assertRedirect('https://login.example.com/go/main?return=%2Flogin');
        $this->get('/')->assertRedirect('https://login.example.com/go/main');
        $this->get('/dashboard/registranti?page=2')
            ->assertRedirect('https://login.example.com/go/main?return=%2Fdashboard%2Fregistranti%3Fpage%3D2');
    }

    public function test_excepted_paths_and_non_web_routes_stay_open(): void
    {
        $this->get('/up')->assertOk()->assertSee('up');
        $this->get('/api/ping')->assertOk();
    }

    public function test_background_requests_get_419_instead_of_a_cross_site_redirect(): void
    {
        $this->withoutMiddleware(\Illuminate\Foundation\Http\Middleware\VerifyCsrfToken::class);
        $this->post('/login', ['email' => 'a@b.c'])->assertStatus(419);
        $this->withHeader('X-Livewire', 'true')->get('/dashboard')->assertStatus(419);
    }

    public function test_a_valid_token_opens_the_app_for_four_hours(): void
    {
        Event::fake([GatewayLogin::class]);
        $this->get('/gateway/callback?token='.self::token().'&return=/dashboard')
            ->assertRedirect('/dashboard')
            ->assertHeader('Referrer-Policy', 'no-referrer')
            ->assertSessionHas('gateway.name', 'Pera Perić');
        Event::assertDispatched(GatewayLogin::class, fn ($e) => $e->sub === 'dev-1' && $e->name === 'Pera Perić');

        // Past the wall, the app's own login takes over; the gateway runs before auth.
        $this->get('/dashboard')->assertRedirect('/login');
        $this->get('/login')->assertOk();
        $this->actingAs(new GenericUser(['id' => 1]))->get('/dashboard')->assertOk();
        $this->assertSame('Pera Perić', json_decode($this->get('/who')->getContent(), true)['name']);

        $this->travel(4 * 3600 + 1)->seconds();
        $this->get('/dashboard')->assertRedirect('https://login.example.com/go/main?return=%2Fdashboard');
    }

    public function test_the_session_never_outlasts_the_device_access(): void
    {
        $this->get('/gateway/callback?token='.self::token(['access_until' => now()->getTimestamp() + 600]));
        $this->travel(601)->seconds();
        $this->get('/login')->assertRedirect('https://login.example.com/go/main?return=%2Flogin');
    }

    public function test_each_token_works_only_once(): void
    {
        $token = self::token();
        $this->get("/gateway/callback?token=$token")->assertRedirect('/');
        $this->flushSession();
        $this->get("/gateway/callback?token=$token")->assertForbidden()->assertSee('Prijavite se ponovo');
        $this->get('/login')->assertRedirect();
    }

    public static function badTokens(): array
    {
        return [
            'other key' => ['other-key'], 'other app' => [['aud' => 'ks']], 'other gateway' => [['iss' => 'Someone else']],
            'expired' => [['iat' => -300, 'exp' => -240]], 'issued in the future' => [['iat' => 300, 'exp' => 360]],
            'access already ended' => [['access_until' => -1]], 'no token id' => [['jti' => '']],
            'tampered claims' => ['tampered'], 'alg none' => ['none'], 'garbage' => ['not-a-token'], 'empty' => [''],
        ];
    }

    #[DataProvider('badTokens')]
    public function test_forged_foreign_expired_and_malformed_tokens_are_refused(array|string $case): void
    {
        Event::fake([GatewayLoginRefused::class]);
        $now = now()->getTimestamp();
        $token = match (true) {
            is_array($case) => self::token(array_map(fn ($v) => in_array($v, [-300, -240, 300, 360, -1], true) ? $now + $v : $v, $case)),
            $case === 'other-key' => self::token([], sodium_crypto_sign_secretkey(sodium_crypto_sign_keypair())),
            $case === 'tampered' => (function () use ($now) {
                [$h, , $s] = explode('.', self::token());

                return "$h.".self::b64url(json_encode(['aud' => 'main', 'sub' => 'x', 'jti' => str_repeat('a', 20), 'iat' => $now, 'exp' => $now + 60, 'access_until' => $now + 999])).".$s";
            })(),
            $case === 'none' => self::b64url('{"alg":"none","typ":"JWT"}').'.'.explode('.', self::token())[1].'.',
            default => $case,
        };
        $this->get('/gateway/callback?token='.urlencode($token))->assertForbidden();
        $this->get('/login')->assertRedirect();
        Event::assertDispatched(GatewayLoginRefused::class);
    }

    public function test_a_missing_public_key_fails_closed(): void
    {
        config(['gateway.public_key' => '']);
        $this->get('/gateway/callback?token='.self::token())->assertForbidden();
    }

    public static function badReturns(): array
    {
        return [['//evil.example'], ['https://evil.example'], ['/\\evil.example'], ["/a\r\nSet-Cookie: x"], ['dashboard']];
    }

    #[DataProvider('badReturns')]
    public function test_return_paths_stay_on_this_site(string $return): void
    {
        $this->get('/gateway/callback?token='.self::token().'&return='.urlencode($return))->assertRedirect('/');
    }

    public function test_another_device_in_the_same_browser_starts_a_fresh_session(): void
    {
        $this->get('/gateway/callback?token='.self::token());
        session()->put('marker', 1);
        $this->get('/gateway/callback?token='.self::token());
        $this->assertSame(1, session('marker'));
        $this->get('/gateway/callback?token='.self::token(['sub' => 'dev-2']));
        $this->assertNull(session('marker'));
        $this->assertSame('dev-2', session('gateway.sub'));
    }

    public function test_check_command_reports_the_setup(): void
    {
        $this->artisan('gateway:check')
            ->expectsOutputToContain('GATEWAY_APP_ID main')
            ->expectsOutputToContain('https://login.example.com/go/main')
            ->expectsOutputToContain('https://obuka.example.com/gateway/callback')
            ->assertSuccessful();

        config(['gateway.public_key' => 'nope', 'cache.default' => 'array']);
        $this->artisan('gateway:check')->expectsOutputToContain('2 problem(s)')->assertFailed();
    }

    private const CHECK = 'https://login.example.com/go/main/check';

    public function test_a_revoked_device_is_thrown_out_of_its_open_session(): void
    {
        config(['gateway.recheck_seconds' => 60]);
        $token = self::token();
        $this->get("/gateway/callback?token=$token");
        $active = true;
        Http::fake([self::CHECK => function () use (&$active) {
            return Http::response(['active' => $active, 'until' => $active ? now()->getTimestamp() + 86400 : 0]);
        }]);

        // Within the first minute nobody asks.
        $this->get('/login')->assertOk();
        Http::assertNothingSent();

        $this->travel(61)->seconds();
        $this->get('/login')->assertOk();
        Http::assertSent(fn (ClientRequest $r) => $r->url() === self::CHECK
            && $r->hasHeader('Authorization', "Bearer $token"));
        $this->assertArrayNotHasKey('token', json_decode($this->get('/who')->getContent(), true));

        // Revoked on the phone: the next check ends the session and sends the browser back.
        $active = false;
        $this->travel(61)->seconds();
        $this->get('/login')->assertRedirect('https://login.example.com/go/main?return=%2Flogin');
        $this->assertNull(session('gateway'));
    }

    public function test_shortened_access_shortens_the_session(): void
    {
        config(['gateway.recheck_seconds' => 60]);
        $this->get('/gateway/callback?token='.self::token());
        $soon = now()->getTimestamp() + 300;
        Http::fake([self::CHECK => Http::response(['active' => true, 'until' => $soon])]);
        $this->travel(61)->seconds();
        $this->get('/login')->assertOk();
        $this->assertSame($soon, session('gateway.until'));
        $this->travel(300)->seconds();
        $this->get('/login')->assertRedirect();
    }

    public function test_an_unreachable_gateway_does_not_throw_anyone_out(): void
    {
        config(['gateway.recheck_seconds' => 60]);
        $this->get('/gateway/callback?token='.self::token());
        $down = true;
        Http::fake([self::CHECK => function () use (&$down) {
            return $down ? throw new ConnectionException('timed out') : Http::response('', 502);
        }]);
        $this->travel(61)->seconds();
        $this->get('/login')->assertOk();
        $down = false;
        $this->travel(61)->seconds();
        $this->get('/login')->assertOk();
    }

    public function test_checks_can_be_turned_off(): void
    {
        $this->assertSame(0, config('gateway.recheck_seconds'));
        $this->get('/gateway/callback?token='.self::token());
        Http::fake();
        $this->travel(3600)->seconds();
        $this->get('/login')->assertOk();
        Http::assertNothingSent();
    }

    public function test_sessions_from_before_the_update_are_left_alone(): void
    {
        // Logged in with the previous version: no token in the session, nothing to check with.
        $this->withSession(['gateway' => ['sub' => 'dev-1', 'name' => 'Ana', 'org' => '', 'until' => now()->getTimestamp() + 3 * 3600]]);
        Http::fake();
        $this->travel(600)->seconds();
        $this->get('/login')->assertOk();
        Http::assertNothingSent();
    }

    private function revoke(array $changes = [], bool $tamper = false)
    {
        $body = json_encode(array_merge([
            'event' => 'device.revoked', 'iss' => 'Prosoft apps', 'aud' => 'main',
            'sub' => 'dev-1', 'iat' => now()->getTimestamp(), 'id' => 'revoke:test',
        ], $changes));
        $sig = sodium_crypto_sign_detached("gateway-revoke-v1\n".$body, sodium_crypto_sign_secretkey(self::pair()));

        return $this->call('POST', '/gateway/revoke', [], [], [], [
            'HTTP_X_GATEWAY_SIGNATURE' => base64_encode($sig), 'CONTENT_TYPE' => 'application/json',
        ], $tamper ? $body.' ' : $body);
    }

    public function test_webhook_blocks_only_the_revoked_device_and_outstanding_tokens(): void
    {
        Http::fake();
        $this->get('/gateway/callback?token='.self::token())->assertRedirect();
        $pending = self::token();
        $this->revoke(['sub' => 'dev-2'])->assertNoContent();
        $this->get('/login')->assertOk();
        $this->revoke()->assertNoContent();
        $this->revoke()->assertNoContent();
        $this->post('/login')->assertStatus(419);
        $this->assertNull(session('gateway'));
        $this->get('/gateway/callback?token='.$pending)->assertForbidden();
        $this->get('/gateway/callback?token='.self::token(['sub' => 'dev-3']))->assertRedirect();
        $this->get('/login')->assertOk();
        Http::assertNothingSent();
    }

    public function test_invalid_or_misdirected_webhooks_leave_sessions_alone(): void
    {
        $this->get('/gateway/callback?token='.self::token());
        $this->post('/gateway/revoke')->assertForbidden();
        $this->revoke([], true)->assertForbidden();
        $this->revoke(['aud' => 'ks'])->assertForbidden();
        $this->revoke(['iss' => 'other'])->assertForbidden();
        $this->revoke(['iat' => now()->getTimestamp() - 121])->assertForbidden();
        $this->get('/login')->assertOk();
    }

    public function test_revocation_survives_artisan_cache_clear_and_is_scoped_to_the_app(): void
    {
        $this->withSession(['gateway' => ['sub' => 'dev-1', 'until' => time() + 3600]]);
        $this->revoke()->assertNoContent();
        $this->artisan('cache:clear')->assertSuccessful();
        config(['gateway.app_id' => 'ks']);
        $this->assertFalse(RevocationStore::isRevoked('dev-1'));
        config(['gateway.app_id' => 'main']);
        $this->assertTrue(RevocationStore::isRevoked('dev-1'));
        $this->get('/login')->assertRedirect();
        $this->assertNull(session('gateway'));
    }

    public function test_delivery_prunes_only_expired_markers_and_refreshes_duplicates(): void
    {
        $this->revoke()->assertNoContent();
        $dir = storage_path('app/gateway/revoked');
        [$first] = glob($dir.'/*');
        touch($first, time() - 6 * 3600);
        $this->revoke()->assertNoContent();
        $this->assertTrue(RevocationStore::isRevoked('dev-1'));
        touch($first, time() - 6 * 3600);
        touch($dir.'/keep', time() - 6 * 3600);
        $this->revoke(['sub' => 'dev-2'])->assertNoContent();
        $this->assertFalse(RevocationStore::isRevoked('dev-1'));
        $this->assertTrue(RevocationStore::isRevoked('dev-2'));
        $this->assertFileExists($dir.'/keep');
    }

    public function test_storage_failure_does_not_acknowledge_the_webhook(): void
    {
        mkdir(storage_path('app/gateway'), 0700, true);
        touch(storage_path('app/gateway/revoked'));
        $this->revoke()->assertStatus(503);
        $this->artisan('gateway:check')->expectsOutputToContain('storage/app/gateway/revoked')->assertFailed();
    }

    public function test_capabilities_are_available_without_a_browser_session_only_when_enabled(): void
    {
        $this->getJson('/gateway/capabilities')->assertOk()->assertExactJson([
            'protocol' => 1, 'revocation_webhook' => true, 'app_id' => 'main',
        ]);
        config(['gateway.enabled' => false]);
        $this->getJson('/gateway/capabilities')->assertNotFound();
    }
}
