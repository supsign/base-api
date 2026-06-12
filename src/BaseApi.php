<?php

namespace Supsign\Laravel;

use Exception;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;

class BaseApi
{
    protected const REQUEST_METHODS = ['delete', 'get', 'patch', 'post', 'put'];

    protected string $authMethod = 'token';
    protected string $authUrl;
    protected string $baseUrl;
    protected string $bearerToken;
    protected int $cacheLifetime = 30;                  // in minutes
    protected string $clientId;
    protected string $clientSecret;
    protected int $connectTimeout = 5;                  // in seconds
    protected string $endpoint;
    protected ?string $endpointCache = null;
    protected array $headers = [];
    protected PendingRequest $request;
    protected array|object $requestData = [];
    protected ?string $requestEncoding = null;
    protected bool|null|string $requestEncodingCache = false;
    protected string $requestMethod;
    protected array|object $response;
    protected int $timeout = 30;                        // in seconds
    protected int $tokenCacheLifetime = 60;             // in minutes
    protected string $tokenKey = 'access_token';
    protected string $tokenCache;
    protected Response $tokenResponse;
    protected string $url;
    protected bool $useCache = false;
    protected bool $useTokenCache = false;

    public function setCacheLifetime(int $minutes): self
    {
        $this->cacheLifetime = abs($minutes);

        return $this;
    }

    public function setTokenCacheLifetime(int $minutes): self
    {
        $this->tokenCacheLifetime = abs($minutes);

        return $this;
    }

    public function useCache(bool $use = true): self
    {
        $this->useCache = $use;

        return $this;
    }

    public function useTokenCache(bool $use = true): self
    {
        $this->useTokenCache = $use;

        return $this;
    }

    protected function authenticateRequest(): self
    {
        switch ($this->authMethod) {
            case 'basic':
                $this->request->withBasicAuth($this->clientId, $this->clientSecret);
                break;

            case 'custom':
                break;

            case 'token':
                $this->request->withToken($this->getBearerToken());
                break;
        }

        return $this;
    }

    protected function applyRequestEncoding(PendingRequest $request): PendingRequest
    {
        switch (strtolower((string) $this->requestEncoding)) {
            case 'asform':
            case 'form':
            case 'x-www-form-urlencoded':
                return $request->asForm();

            default:
                return $request;
        }
    }

    protected function cacheResponse(): self
    {
        if ($this->useCache && !empty($this->response)) {
            Cache::put($this->getCacheKey(), $this->response, $this->cacheLifetime * 60);
        }

        return $this;
    }

    protected function checkResponse(Response $response): self
    {
        $response->throw();

        return $this;
    }

    protected function cacheToken(string $token): self
    {
        if ($this->useTokenCache) {
            Cache::add($this->getTokenCacheKey(), $token, $this->tokenCacheLifetime * 60);
        }

        return $this;
    }

    protected function executeCall(): self
    {
        if ($this->loadResponseFromCache()) {
            return $this;
        }

        try {
            return $this
                ->makeRequest()
                ->authenticateRequest()
                ->setResponse(
                    $this->request->{$this->requestMethod}($this->getEndpoint(), $this->getRequestData())
                );
        } catch (\Throwable $e) {
            // a temporary request encoding must not leak into the next call
            // when the request itself fails (e.g. a connection timeout)
            $this->restoreRequestEncoding();

            throw $e;
        }
    }

    protected function fetchBearerToken(array $requestData = [], string $requestMethod = 'post'): self
    {
        $requestData = array_merge([
            'client_id' => $this->clientId,
            'client_secret' => $this->clientSecret,
            'grant_type' => 'client_credentials',
            'scope' => 'token',
        ], $requestData);

        $this->tokenResponse = $this
            ->applyRequestEncoding(
                Http::connectTimeout($this->connectTimeout)->timeout($this->timeout)
            )
            ->{$requestMethod}($this->authUrl, $requestData);

        return $this->checkResponse($this->tokenResponse);
    }

    protected function getBearerToken(): string
    {
        if ($this->loadTokenFromCache()) {
            return $this->tokenCache;
        }

        if (empty($this->tokenResponse)) {
            $this->fetchBearerToken();
        }

        $this->cacheToken($token = $this->tokenResponse->json($this->tokenKey));

        return $token;
    }

    protected function getCacheKey(): string
    {
        if (empty($this->endpoint)) {
            throw new Exception('no endpoint was specified');
        }

        // use the resolved endpoint: getEndpoint() consumes ":param" entries from
        // the request data, so building the key from the raw endpoint before and
        // after resolution would produce two different keys for the same call
        // (cache lookups for keyed endpoints could then never hit)
        return static::class.':'.$this->baseUrl.'/'.$this->getEndpoint().':'.md5(serialize($this->requestData));
    }

    protected function getHeaders(): array
    {
        return $this->headers;
    }

    protected function getEndpoint(): string
    {
        if (!is_null($this->endpointCache)) {
            return $this->endpointCache;
        }

        $endpoint = $this->endpoint;

        foreach ($this->requestData as $key => $value) {
            $urlParameter = ':'.$key;

            if (str_contains($endpoint, $urlParameter)) {
                $endpoint = str_replace($urlParameter, $value, $endpoint);

                unset($this->requestData[$key]);
            }
        }

        $this->endpointCache = $endpoint;

        return $endpoint;
    }

    protected function getRequestData(): mixed
    {
        return $this->requestData;
    }

    protected function getResponse(): array|object
    {
        return $this->response;
    }

    protected function getTokenCacheKey(): string
    {
        return static::class.':'.$this->authUrl.':'.md5(serialize($this->requestData));
    }

    protected function loadResponseFromCache(): bool
    {
        if (!$this->useCache) {
            return false;
        }

        // single read instead of has()+get(): an entry expiring between the two
        // calls would assign null to the typed $response property (TypeError)
        $miss = new \stdClass;
        $cached = Cache::get($this->getCacheKey(), $miss);

        if ($cached === $miss || (!is_array($cached) && !is_object($cached))) {
            return false;
        }

        $this->response = $cached;

        return true;
    }

    protected function loadTokenFromCache(): bool
    {
        if ($existsInCache = $this->useTokenCache && Cache::has($this->getTokenCacheKey())) {
            $this->tokenCache = Cache::get($this->getTokenCacheKey());
        }

        return $existsInCache;
    }

    protected function makeCall(string $endpoint, array|object $requestData = [], string $requestMethod = 'get'): array|object
    {
        return $this
            ->setEndpoint($endpoint)
            ->setRequestData($requestData)
            ->setRequestMethod($requestMethod)
            ->executeCall()
            ->getResponse();
    }

    protected function makeRequest(): self
    {
        $this->request = $this->applyRequestEncoding(
            Http::baseUrl($this->baseUrl)
                ->connectTimeout($this->connectTimeout)
                ->timeout($this->timeout)
                ->withHeaders($this->getHeaders())
        );

        return $this;
    }

    protected function setEndpoint(string $endpoint): self
    {
        $this->endpoint = $endpoint;
        $this->endpointCache = null;

        return $this;
    }

    protected function setRequestData(array|object $requestData): self
    {
        $this->requestData = $requestData;

        return $this;
    }

    protected function restoreRequestEncoding(): self
    {
        if ($this->requestEncodingCache === false) {
            return $this;
        }

        $this->requestEncoding = $this->requestEncodingCache;
        $this->requestEncodingCache = false;

        return $this;
    }

    protected function setRequestMethod(string $requestMethod): self
    {
        $requestMethod = strtolower($requestMethod);

        if (!in_array($requestMethod, self::REQUEST_METHODS)) {
            throw new \Exception('"'.$requestMethod.'" is not a valid HTTP method');
        }

        $this->requestMethod = $requestMethod;

        return $this;
    }

    protected function setResponse(Response $response): self
    {
        $this
            ->restoreRequestEncoding()
            ->checkResponse($response)
            ->response = $this->decodeResponseBody($response);

        return $this->cacheResponse();
    }

    protected function decodeResponseBody(Response $response): array|object
    {
        $body = $response->body();

        if (trim($body) === '') {
            return new \stdClass;
        }

        $decoded = json_decode($body);

        if (json_last_error() !== JSON_ERROR_NONE) {
            // previously this assigned the failed decode result (null) to the
            // typed $response property and crashed with an opaque TypeError
            throw new Exception('response body is not valid JSON: '.json_last_error_msg());
        }

        if (!is_array($decoded) && !is_object($decoded)) {
            // JSON scalar bodies (e.g. a bare string from an RPC-style action)
            // are wrapped so the array|object contract keeps holding
            return (object) ['value' => $decoded];
        }

        return $decoded;
    }

    protected function setTemporaryRequestEncoding(?string $encoding): self
    {
        $this->requestEncodingCache = $this->requestEncoding;
        $this->requestEncoding = $encoding;

        return $this;
    }

    protected function useBasicAuth(): self
    {
        $this->authMethod = 'basic';

        return $this;
    }

    protected function useCustomAuth(): self
    {
        $this->authMethod = 'custom';

        return $this;
    }
}