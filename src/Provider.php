<?php

declare(strict_types=1);

namespace Wispr\OAuth;

/**
 * What a social provider must implement: an authorisation URL, a token exchange
 * and an identity. All the differences between GitHub and Google live in those
 * three methods and nowhere else.
 */
interface Provider
{
    public function name(): string;

    /** GitHub's OAuth apps do not implement PKCE; Google's does. */
    public function usesPkce(): bool;

    public function authorizeUrl(string $state, string $codeChallenge): string;

    /** Exchanges the code for an access token, or null when the provider refuses. */
    public function accessToken(string $code, string $codeVerifier): ?string;

    public function identity(string $accessToken): ?Identity;
}
