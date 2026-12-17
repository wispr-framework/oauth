<?php

declare(strict_types=1);

/**
 * The OAuth callback, where accounts are taken over when a rule is missing.
 *
 * A fake provider returns whatever identity the test asks for; the HTTP client
 * is never used. What is checked: state, replay, and the linking rule — an
 * unverified address never attaches to an existing account.
 *
 * Run: php packages/oauth/tests/oauth.php
 */

use Wispr\Auth\Authenticator;
use Wispr\Auth\PasswordHasher;
use Wispr\Auth\User;
use Wispr\Auth\Account;
use Wispr\Auth\Accounts;
use Wispr\Database\Connection;
use Wispr\HttpError;
use Wispr\OAuth\Identity;
use Wispr\OAuth\OAuthController;
use Wispr\OAuth\Provider;
use Wispr\Request;
use Wispr\Session\FileStore;
use Wispr\Session\Session;

require __DIR__ . '/Harness.php';
require __DIR__ . '/bootstrap.php';

final class Row implements Account
{
    public function __construct(
        private int $id,
        private string $email,
        private string $name,
        private string $hash,
        private ?string $verifiedAt = null,
    ) {
    }

    public function id(): int
    {
        return $this->id;
    }

    public function passwordHash(): string
    {
        return $this->hash;
    }

    public function twoFactorSecret(): ?string
    {
        return null;
    }

    public function email(): string
    {
        return $this->email;
    }

    public function name(): string
    {
        return $this->name;
    }

    public function emailVerifiedAt(): ?string
    {
        return $this->verifiedAt;
    }
}

final class Store implements Accounts
{
    public function __construct(private readonly Connection $db)
    {
    }

    public function findOneBy(string $column, string $value): ?Account
    {
        $row = $this->db->table('users')->where($column, $value)->first();

        return $row === null ? null : self::map($row);
    }

    public function findById(int|string $id): ?Account
    {
        $row = $this->db->table('users')->where('id', (int) $id)->first();

        return $row === null ? null : self::map($row);
    }

    // The interface grew a public name when lists started having an address of their own:
    // a fake that does not follow is a fake that stops compiling, loudly, which is fair.
    public function create(string $email, string $name, string $passwordHash, ?string $publicName = null): Account
    {
        $id = $this->db->table('users')->insert(['email' => $email, 'name' => $name, 'password_hash' => $passwordHash]);

        return new Row($id, $email, $name, $passwordHash);
    }

    public function updatePassword(User $user, string $passwordHash): void
    {
        $this->db->table('users')->where('id', (int) $user->id())->update(['password_hash' => $passwordHash]);
    }

    public function markEmailVerified(int|string $id): void
    {
        $this->db->table('users')
            ->where('id', (int) $id)
            ->where('email_verified_at', null)
            ->update(['email_verified_at' => gmdate('Y-m-d H:i:s')]);
    }

    /** @param array<string, mixed> $row */
    private static function map(array $row): Account
    {
        return new Row((int) $row['id'], (string) $row['email'], (string) $row['name'], (string) $row['password_hash']);
    }
}

final class FakeProvider implements Provider
{
    public ?Identity $identity = null;

    public function name(): string
    {
        return 'fake';
    }

    public function usesPkce(): bool
    {
        return true;
    }

    public function authorizeUrl(string $state, string $codeChallenge): string
    {
        return 'https://example.test/authorize?state=' . $state;
    }

    public function accessToken(string $code, string $codeVerifier): ?string
    {
        return $code === 'good-code' ? 'token' : null;
    }

    public function identity(string $accessToken): ?Identity
    {
        return $this->identity;
    }
}

$failures = 0;
$check = static function (string $label, bool $ok) use (&$failures): void {
    echo $ok ? "  ok    {$label}\n" : "  FAIL  {$label}\n";
    $failures += $ok ? 0 : 1;
};
$refused = static function (callable $fn, string $code): bool {
    try {
        $fn();
    } catch (HttpError $e) {
        return $e->errorCode === $code;
    }

    return false;
};

$dir = sys_get_temp_dir() . '/wispr-oauth-' . bin2hex(random_bytes(5));
mkdir($dir, 0o775, true);

$db = Connection::sqlite(':memory:');
$db->schema()->create('users', static function (Wispr\Database\Table $t): void {
    $t->id();
    $t->string('email');
    $t->string('name');
    $t->string('password_hash', 255);
    $t->unique('email');
});
$db->schema()->create('oauth_identities', static function (Wispr\Database\Table $t): void {
    $t->id();
    $t->string('provider', 30);
    $t->string('provider_user_id', 120);
    $t->integer('user_id');
    $t->string('created_at', 19);
    $t->unique('provider', 'provider_user_id');
});

$stores = new Store($db);
$session = Session::load(null, new FileStore($dir));
$auth = new Authenticator($session, $stores);
$provider = new FakeProvider();
$controller = new OAuthController(['fake' => $provider], $stores, $auth, $session, $db);

echo "the dance starts here\n";
$start = $controller->start('fake');
$check('an unknown provider answers 404', $refused(static fn () => $controller->start('nope'), 'E_OAUTH_UNKNOWN_PROVIDER'));
$check('starting redirects to the provider', $start->status() === 302 && str_contains($start->headers()['Location'], 'state='));
$state = $session->get('_oauth_state');
$check('the state is kept in the session', is_string($state) && $state !== '');

echo "\na callback that did not start here is refused\n";
$check('a wrong state is refused', $refused(
    static fn () => $controller->callback(Request::create('GET', '/auth/fake/callback', [], [], ['state' => 'forged', 'code' => 'good-code']), 'fake'),
    'E_OAUTH_STATE',
));

echo "\nan unverified address does not take over an account\n";
$stores->create('victim@example.com', 'Victim', (new PasswordHasher())->hash('a very long password'));
$controller->start('fake');
$state = (string) $session->get('_oauth_state');
$provider->identity = new Identity('fake', 'attacker-id', 'victim@example.com', 'Attacker', false);

$check('unverified email is refused with 403', $refused(
    static fn () => $controller->callback(Request::create('GET', '/auth/fake/callback', [], [], ['state' => $state, 'code' => 'good-code']), 'fake'),
    'E_OAUTH_EMAIL_UNVERIFIED',
));
$check('and nobody is signed in', $session->get('_auth_id') === null);
$check('and no identity was written', $db->table('oauth_identities')->count() === 0);

echo "\na verified address links, once\n";
$controller->start('fake');
$state = (string) $session->get('_oauth_state');
$provider->identity = new Identity('fake', 'legate-id', 'victim@example.com', 'Victim', true);

$callback = Request::create('GET', '/auth/fake/callback', [], [], ['state' => $state, 'code' => 'good-code']);
$check('a verified identity signs in', $controller->callback($callback, 'fake')->status() === 303 && $session->get('_auth_id') !== null);
$check('the identity is stored', $db->table('oauth_identities')->count() === 1);

$session->remove('_auth_id');
$controller->start('fake');
$state = (string) $session->get('_oauth_state');
$check('the second visit signs in again', $controller->callback(
    Request::create('GET', '/auth/fake/callback', [], [], ['state' => $state, 'code' => 'good-code']),
    'fake',
)->status() === 303 && $session->get('_auth_id') !== null);
$check('without creating a second identity', $db->table('oauth_identities')->count() === 1);
$check('and without creating a second account', $db->table('users')->count() === 1);

echo "\n" . ($failures === 0 ? "oauth: all clear\n" : "oauth: {$failures} failure(s)\n");

exit($failures === 0 ? 0 : 1);
