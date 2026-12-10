<?php

declare(strict_types=1);

namespace Wispr\OAuth;

use Wispr\Auth\Authenticator;
use Wispr\Auth\PasswordHasher;
use Wispr\AuthKit\Accounts;
use Wispr\Database\Connection;
use Wispr\HttpError;
use Wispr\Map\Get;
use Wispr\Request;
use Wispr\Response;
use Wispr\Session\Session;

/**
 * Two routes: start the dance, and come back from it.
 *
 * The rules that matter are in the callback, and each one closes a way to take
 * over an account:
 *
 *   - the `state` is compared, then deleted, so a replayed callback fails;
 *   - an identity already linked signs straight in, whatever its email says now;
 *   - a new identity may only attach to an existing account when the provider
 *     says the address is verified — otherwise a provider that hands out
 *     unverified addresses would be a way into somebody else's account.
 */
final class OAuthController
{
    /** @param array<string, Provider> $providers */
    public function __construct(
        private readonly array $providers,
        private readonly Accounts $accounts,
        private readonly Authenticator $auth,
        private readonly Session $session,
        private readonly Connection $db,
        private readonly string $afterLogin = '/',
        private readonly string $table = 'oauth_identities',
    ) {
    }

    #[Get('/auth/{provider}')]
    public function start(string $provider): Response
    {
        $implementation = $this->provider($provider);

        $state = bin2hex(random_bytes(16));
        $verifier = self::base64Url(random_bytes(48));
        $challenge = self::base64Url(hash('sha256', $verifier, true));

        $this->session->set('_oauth_state', $state);
        $this->session->set('_oauth_verifier', $verifier);

        return Response::redirect($implementation->authorizeUrl($state, $challenge), 302);
    }

    #[Get('/auth/{provider}/callback')]
    public function callback(Request $request, string $provider): Response
    {
        $implementation = $this->provider($provider);
        $query = $request->query;

        if (isset($query['error'])) {
            throw new HttpError(
                400,
                'E_OAUTH_REFUSED',
                'The provider refused the sign-in.',
                'Try again, or sign in with your password.',
            );
        }

        $state = is_string($query['state'] ?? null) ? $query['state'] : '';
        $expected = $this->session->get('_oauth_state');
        $this->session->remove('_oauth_state');

        if (!is_string($expected) || $expected === '' || !hash_equals($expected, $state)) {
            throw new HttpError(
                400,
                'E_OAUTH_STATE',
                'That sign-in did not start here, or it expired.',
                'Start again from the sign-in page.',
            );
        }

        $verifier = $this->session->get('_oauth_verifier');
        $this->session->remove('_oauth_verifier');

        $code = is_string($query['code'] ?? null) ? $query['code'] : '';
        $token = $code === '' ? null : $implementation->accessToken($code, is_string($verifier) ? $verifier : '');

        if ($token === null) {
            throw new HttpError(502, 'E_OAUTH_TOKEN', 'The provider did not return a token.', 'Try again in a moment.');
        }

        $identity = $implementation->identity($token);

        if ($identity === null) {
            throw new HttpError(502, 'E_OAUTH_PROFILE', 'The provider did not return a profile.', 'Try again in a moment.');
        }

        $account = $this->resolve($identity);
        $this->auth->login($account);

        return Response::redirect($this->afterLogin);
    }

    private function resolve(Identity $identity): \Wispr\AuthKit\Account
    {
        $link = $this->db->table($this->table)
            ->where('provider', $identity->provider)
            ->where('provider_user_id', $identity->providerId)
            ->first();

        if ($link !== null) {
            $linked = $this->accounts->findById((int) $link['user_id']);

            if ($linked !== null) {
                return $linked;
            }

            // The account is gone; the link is dead weight.
            $this->db->table($this->table)->where('id', (int) $link['id'])->delete();
        }

        if ($identity->email === null || $identity->email === '') {
            throw new HttpError(
                403,
                'E_OAUTH_NO_EMAIL',
                'The provider did not share an email address.',
                'Sign in with your password, then link this account from your profile.',
            );
        }

        if (!$identity->emailVerified) {
            throw new HttpError(
                403,
                'E_OAUTH_EMAIL_UNVERIFIED',
                'The provider has not verified that address.',
                'Verify it with the provider, or sign in with your password.',
            );
        }

        $existing = $this->accounts->findOneBy('email', $identity->email);

        if ($existing === null) {
            // No password anybody knows: the account exists only through this
            // provider until the person sets one via "forgot your password".
            $existing = $this->accounts->create(
                $identity->email,
                $identity->name,
                (new PasswordHasher())->hash(bin2hex(random_bytes(32))),
            );
        }

        $this->db->table($this->table)->insert([
            'provider' => $identity->provider,
            'provider_user_id' => $identity->providerId,
            'user_id' => (int) $existing->id(),
            'created_at' => gmdate('Y-m-d H:i:s'),
        ]);

        return $existing;
    }

    private function provider(string $name): Provider
    {
        if (!isset($this->providers[$name])) {
            throw new HttpError(
                404,
                'E_OAUTH_UNKNOWN_PROVIDER',
                'This sign-in provider is not configured.',
                'Use one of the providers the application declares, or sign in with your password.',
            );
        }

        return $this->providers[$name];
    }

    private static function base64Url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
