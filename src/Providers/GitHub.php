<?php

declare(strict_types=1);

namespace Wispr\OAuth\Providers;

use Wispr\OAuth\HttpClient;
use Wispr\OAuth\Identity;
use Wispr\OAuth\Provider;

/**
 * GitHub: OAuth 2.0 without PKCE (its OAuth apps do not offer it), and an
 * address that is only trustworthy when /user/emails marks it primary and
 * verified — the profile's `email` field can be anything the user typed.
 */
final class GitHub implements Provider
{
    public function __construct(
        private readonly HttpClient $http,
        private readonly string $clientId,
        private readonly string $clientSecret,
        private readonly string $redirectUri,
    ) {
    }

    public function name(): string
    {
        return 'github';
    }

    public function usesPkce(): bool
    {
        return false;
    }

    public function authorizeUrl(string $state, string $codeChallenge): string
    {
        return 'https://github.com/login/oauth/authorize?' . http_build_query([
            'client_id' => $this->clientId,
            'redirect_uri' => $this->redirectUri,
            'scope' => 'read:user user:email',
            'state' => $state,
        ]);
    }

    public function accessToken(string $code, string $codeVerifier): ?string
    {
        $response = $this->http->request(
            'POST',
            'https://github.com/login/oauth/access_token',
            ['Accept' => 'application/json', 'Content-Type' => 'application/x-www-form-urlencoded'],
            http_build_query([
                'client_id' => $this->clientId,
                'client_secret' => $this->clientSecret,
                'code' => $code,
                'redirect_uri' => $this->redirectUri,
            ]),
        );

        $payload = json_decode($response['body'], true);

        return is_array($payload) && is_string($payload['access_token'] ?? null) ? $payload['access_token'] : null;
    }

    public function identity(string $accessToken): ?Identity
    {
        $headers = ['Authorization' => 'Bearer ' . $accessToken, 'Accept' => 'application/vnd.github+json', 'User-Agent' => 'wispr-oauth'];

        $profile = json_decode($this->http->request('GET', 'https://api.github.com/user', $headers)['body'], true);

        if (!is_array($profile) || !isset($profile['id'])) {
            return null;
        }

        $emails = json_decode($this->http->request('GET', 'https://api.github.com/user/emails', $headers)['body'], true);
        $verified = null;

        foreach (is_array($emails) ? $emails : [] as $entry) {
            if (is_array($entry) && ($entry['primary'] ?? false) === true && ($entry['verified'] ?? false) === true) {
                $verified = (string) $entry['email'];
                break;
            }
        }

        return new Identity(
            'github',
            (string) $profile['id'],
            $verified ?? (is_string($profile['email'] ?? null) ? $profile['email'] : null),
            (string) ($profile['name'] ?? $profile['login'] ?? 'GitHub user'),
            $verified !== null,
        );
    }
}
