<?php

declare(strict_types=1);

namespace Wispr\OAuth\Providers;

use Wispr\OAuth\HttpClient;
use Wispr\OAuth\Identity;
use Wispr\OAuth\Provider;

/**
 * Google: OpenID Connect, PKCE mandatory here, and `email_verified` in the
 * userinfo response — which is the flag the linking rule depends on.
 */
final class Google implements Provider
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
        return 'google';
    }

    public function usesPkce(): bool
    {
        return true;
    }

    public function authorizeUrl(string $state, string $codeChallenge): string
    {
        return 'https://accounts.google.com/o/oauth2/v2/auth?' . http_build_query([
            'client_id' => $this->clientId,
            'redirect_uri' => $this->redirectUri,
            'response_type' => 'code',
            'scope' => 'openid email profile',
            'state' => $state,
            'code_challenge' => $codeChallenge,
            'code_challenge_method' => 'S256',
        ]);
    }

    public function accessToken(string $code, string $codeVerifier): ?string
    {
        $response = $this->http->request(
            'POST',
            'https://oauth2.googleapis.com/token',
            ['Accept' => 'application/json', 'Content-Type' => 'application/x-www-form-urlencoded'],
            http_build_query([
                'client_id' => $this->clientId,
                'client_secret' => $this->clientSecret,
                'code' => $code,
                'code_verifier' => $codeVerifier,
                'grant_type' => 'authorization_code',
                'redirect_uri' => $this->redirectUri,
            ]),
        );

        $payload = json_decode($response['body'], true);

        return is_array($payload) && is_string($payload['access_token'] ?? null) ? $payload['access_token'] : null;
    }

    public function identity(string $accessToken): ?Identity
    {
        $response = $this->http->request(
            'GET',
            'https://openidconnect.googleapis.com/v1/userinfo',
            ['Authorization' => 'Bearer ' . $accessToken, 'Accept' => 'application/json'],
        );

        $profile = json_decode($response['body'], true);

        if (!is_array($profile) || !is_string($profile['sub'] ?? null)) {
            return null;
        }

        return new Identity(
            'google',
            (string) $profile['sub'],
            is_string($profile['email'] ?? null) ? $profile['email'] : null,
            (string) ($profile['name'] ?? 'Google user'),
            ($profile['email_verified'] ?? false) === true,
        );
    }
}
