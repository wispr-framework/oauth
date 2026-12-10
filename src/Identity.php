<?php

declare(strict_types=1);

namespace Wispr\OAuth;

/**
 * Who the provider says you are.
 *
 * `emailVerified` is the field that decides whether an existing account may be
 * linked. A provider that does not say — or says no — must never be trusted with
 * an address the application already knows: that is how an account is taken over.
 */
final class Identity
{
    public function __construct(
        public readonly string $provider,
        public readonly string $providerId,
        public readonly ?string $email,
        public readonly string $name,
        public readonly bool $emailVerified,
    ) {
    }
}
