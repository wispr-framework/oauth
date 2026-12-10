<?php

declare(strict_types=1);

namespace Wispr\OAuth;

use Wispr\OAuth\Providers\GitHub;
use Wispr\OAuth\Providers\Google;

/**
 * curl, because the kernel ships no HTTP client and this package must not pull
 * one for two calls. An application with its own client (PSR-18, a mock) passes
 * it instead.
 */
final class CurlClient implements HttpClient
{
    public function request(string $method, string $url, array $headers = [], ?string $body = null): array
    {
        if ($method === '') {
            $method = 'GET';
        }

        $handle = curl_init($url);

        if ($handle === false) {
            return ['status' => 0, 'body' => ''];
        }

        $lines = [];

        foreach ($headers as $name => $value) {
            $lines[] = $name . ': ' . $value;
        }

        // One call per option: the typed stub for curl_setopt_array() refuses an
        // array whose shape it cannot pin down exactly, and five lines read fine.
        curl_setopt($handle, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($handle, CURLOPT_CUSTOMREQUEST, $method);
        curl_setopt($handle, CURLOPT_HTTPHEADER, $lines);
        curl_setopt($handle, CURLOPT_TIMEOUT, 10);
        curl_setopt($handle, CURLOPT_CONNECTTIMEOUT, 5);
        curl_setopt($handle, CURLOPT_FOLLOWLOCATION, false);

        if ($body !== null) {
            curl_setopt($handle, CURLOPT_POSTFIELDS, $body);
        }

        $response = curl_exec($handle);
        $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);

        return ['status' => $status, 'body' => is_string($response) ? $response : ''];
    }
}
