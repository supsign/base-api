<?php

namespace Supsign\Laravel;

use Exception;
use GuzzleHttp\Exception\ConnectException;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\RequestException;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Throwable;

class BaseApi
{
    protected const IDEMPOTENT_METHODS = ['delete', 'get', 'head', 'options', 'put'];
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
    protected int $retryBaseDelay = 2000;               // in milliseconds
    protected int $retryMaxDelay = 60000;               // in milliseconds
    protected array $retryStatusCodes = [408, 425, 429];
    protected int $retryTimes = 4;
    protected int $timeout = 30;                        // in seconds
    protected int $tokenCacheLifetime = 60;             // in minutes
    protected string $tokenKey = 'access_token';
    protected string $tokenCache;
    protected ?string $tokenRequestEncoding = null;     // null = wie $requestEncoding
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

    /**
     * $encoding erlaubt es, den Token-Call anders zu kodieren als die
     * Daten-Calls. Sophos etwa verlangt die Credentials formkodiert, weist
     * einen Daten-Call mit demselben Content-Type aber als 415 zurueck.
     */
    protected function applyRequestEncoding(PendingRequest $request, ?string $encoding = null): PendingRequest
    {
        switch (strtolower($encoding ?? $this->requestEncoding ?? '')) {
            case 'asform':
            case 'form':
            case 'x-www-form-urlencoded':
                return $request->asForm();

            default:
                return $request;
        }
    }

    /**
     * Ohne Retry wird jede sporadische 429/5xx-Antwort und jeder Verbindungs-
     * abbruch sofort zur Exception und bricht den Aufrufer ab.
     *
     * $replayable erlaubt den Retry auch dort, wo die Methode nicht idempotent
     * ist, der Request aber nichts anlegt (Token-Call). Laravel reicht die
     * Methode erst ab 12.x an den Callback, davor gilt die des letzten makeCall().
     */
    protected function applyRetryPolicy(PendingRequest $request, bool $replayable = false): PendingRequest
    {
        return $request->retry(
            $this->retryTimes,
            fn (int $attempt, Throwable $exception): int => $this->getRetryDelay($attempt, $exception),
            fn (Throwable $exception, PendingRequest $request, ?string $method = null): bool => $this->isTransientError($exception)
                && ($replayable || $this->isIdempotent($method ?? $this->requestMethod ?? '') || $this->isUnprocessed($exception)),
        );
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

    /**
     * Ein 401 auf dem Daten-Call heisst, dass der ausgestellte Token nicht
     * (mehr) greift. Ein Wiederholen mit demselben Authorization-Header waere
     * zwecklos, deshalb wird der Token verworfen und der Call einmal neu
     * aufgebaut. Kam der 401 dagegen vom Token-Endpoint selbst oder ist der
     * Token statisch gesetzt, liegt gar kein geholter Token vor - dann stimmen
     * die Credentials nicht und ein zweiter Versuch belastet nur den
     * Auth-Endpoint.
     */
    protected function executeCall(): self
    {
        if ($this->loadResponseFromCache()) {
            return $this;
        }

        try {
            return $this->sendRequest();
        } catch (RequestException $exception) {
            if ($exception->response->status() !== 401 || !$this->hasFetchedToken()) {
                throw $exception;
            }

            return $this->forgetToken()->sendRequest();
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
            ->applyRetryPolicy(
                $this->applyRequestEncoding(
                    Http::connectTimeout($this->connectTimeout)->timeout($this->timeout),
                    $this->tokenRequestEncoding,
                ),
                true,
            )
            ->{$requestMethod}($this->authUrl, $requestData);

        return $this->checkResponse($this->tokenResponse);
    }

    protected function forgetToken(): self
    {
        if ($this->useTokenCache) {
            Cache::forget($this->getTokenCacheKey());
        }

        unset($this->tokenCache, $this->tokenResponse);

        return $this;
    }

    protected function getBearerToken(): string
    {
        if (!empty($this->bearerToken)) {
            return $this->bearerToken;
        }

        if ($this->loadTokenFromCache()) {
            return $this->tokenCache;
        }

        if (empty($this->tokenResponse)) {
            $this->fetchBearerToken();
        }

        if (empty($token = $this->tokenResponse->json($this->tokenKey))) {
            throw new Exception('token response did not contain "'.$this->tokenKey.'": '.substr($this->tokenResponse->body(), 0, 500));
        }

        $this->cacheToken($token);

        return $token;
    }

    protected function getCacheKey(): string
    {
        if (empty($this->endpoint)) {
            throw new Exception('no endpoint was specified');
        }

        return static::class.':'.$this->baseUrl.'/'.$this->endpoint.':'.md5(serialize($this->requestData));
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

    /**
     * Der Retry-After-Header kommt je nach Anbieter als Sekundenzahl oder als
     * HTTP-Datum. Ohne Header wird exponentiell zurueckgewichen.
     */
    protected function getRetryAfterDelay(Throwable $exception): ?int
    {
        if (!$exception instanceof RequestException) {
            return null;
        }

        if (($retryAfter = trim($exception->response->header('Retry-After'))) === '') {
            return null;
        }

        if (ctype_digit($retryAfter)) {
            return $retryAfter * 1000;
        }

        if (($retryAt = strtotime($retryAfter)) === false) {
            return null;
        }

        return max(0, $retryAt - time()) * 1000;
    }

    protected function getRetryDelay(int $attempt, Throwable $exception): int
    {
        $delay = $this->getRetryAfterDelay($exception) ?? $this->retryBaseDelay * 2 ** ($attempt - 1);

        return min($delay, $this->retryMaxDelay);
    }

    protected function getTokenCacheKey(): string
    {
        return static::class.':'.$this->authUrl.':'.md5(serialize($this->requestData));
    }

    protected function hasFetchedToken(): bool
    {
        return isset($this->tokenResponse) || isset($this->tokenCache);
    }

    protected function isIdempotent(string $method): bool
    {
        return in_array(strtolower($method), self::IDEMPOTENT_METHODS);
    }

    protected function isTransientError(Throwable $exception): bool
    {
        if ($exception instanceof ConnectionException) {
            return true;
        }

        if (!$exception instanceof RequestException) {
            return false;
        }

        return $exception->response->serverError() || in_array($exception->response->status(), $this->retryStatusCodes);
    }

    /**
     * Ein POST oder PATCH darf nur wiederholt werden, wenn sicher nichts
     * angekommen ist. Nach einem Lese-Timeout oder einer 5xx-Antwort kann der
     * Server ihn schon verarbeitet haben, ein zweiter Versuch legt dann doppelt
     * an (doppelte SMS, doppelte Mail). Sicher ist: Der Verbindungsaufbau ist
     * gescheitert, bevor ein Byte des Requests rausging (cURL meldet dann
     * request_size 0), oder der Server lehnt mit einem Status aus
     * $retryStatusCodes ausdruecklich ab.
     */
    protected function isUnprocessed(Throwable $exception): bool
    {
        if ($exception instanceof RequestException) {
            return in_array($exception->response->status(), $this->retryStatusCodes);
        }

        $previous = $exception->getPrevious();

        return $previous instanceof ConnectException && ($previous->getHandlerContext()['request_size'] ?? null) === 0;
    }

    protected function loadResponseFromCache(): bool
    {
        if ($existsInCache = $this->useCache && Cache::has($this->getCacheKey())) {
            $this->response = Cache::get($this->getCacheKey());
        }

        return $existsInCache;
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
        $this->request = $this->applyRetryPolicy(
            $this->applyRequestEncoding(
                Http::baseUrl($this->baseUrl)
                    ->connectTimeout($this->connectTimeout)
                    ->timeout($this->timeout)
                    ->withHeaders($this->getHeaders())
            )
        );

        return $this;
    }

    protected function sendRequest(): self
    {
        return $this
            ->makeRequest()
            ->authenticateRequest()
            ->setResponse(
                $this->request->{$this->requestMethod}($this->getEndpoint(), $this->getRequestData())
            );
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
            ->response = json_decode($response->body());

        return $this->cacheResponse();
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