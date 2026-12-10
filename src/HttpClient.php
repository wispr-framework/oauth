<?php

declare(strict_types=1);

namespace Wispr\OAuth;

/**
 * The two HTTP calls a provider needs, behind an interface so the flow is
 * testable without a network and without credentials.
 */
interface HttpClient
{
    /**
     * @param array<string, string> $headers
     * @return array{status: int, body: string}
     */
    public function request(string $method, string $url, array $headers = [], ?string $body = null): array;
}
