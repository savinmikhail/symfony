<?php

declare(strict_types=1);

namespace Auth0\Symfony;

use Auth0\SDK\Configuration\SdkConfiguration;
use Auth0\SDK\Contract\StoreInterface;
use Auth0\SDK\Token;
use Auth0\Symfony\Contracts\BundleInterface;
use Auth0\Symfony\Controllers\AuthenticationController;
use Auth0\Symfony\Security\{Authenticator, Authorizer, UserProvider};
use Auth0\Symfony\Stores\SessionStore;
use OpenSSLAsymmetricKey;
use Psr\Cache\CacheItemPoolInterface;
use Psr\EventDispatcher\ListenerProviderInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\{RequestFactoryInterface, ResponseFactoryInterface, StreamFactoryInterface};
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\{ContainerBuilder, Reference};
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;

final class Auth0Bundle extends AbstractBundle implements BundleInterface
{
    public function configure(DefinitionConfigurator $definition): void
    {
        $definition->import(resource: '../config/definition.php');
    }

    /**
     * @param array<mixed>          $config       The configuration array.
     * @param ContainerConfigurator $configurator The container configurator.
     * @param ContainerBuilder      $container    The container builder.
     */
    public function loadExtension(array $config, ContainerConfigurator $configurator, ContainerBuilder $container): void
    {
        $sdkConfig = $config['sdk'] ?? [];

        /**
         * @var array{strategy: string, domain: ?string, custom_domain: ?string, client_id: ?string, redirect_uri: ?string, client_secret: ?string, audiences: null|array<string>, organizations: null|array<string>, use_pkce: bool, scopes: null|array<string>, response_mode: string, response_type: string, token_algorithm: ?string, token_jwks_uri: ?string, token_max_age: ?int, token_leeway: ?int, token_cache: ?CacheItemPoolInterface, token_cache_ttl: int, http_client: null|ClientInterface|string, http_max_retries: int, http_request_factory: null|RequestFactoryInterface|string, http_response_factory: null|ResponseFactoryInterface|string, http_stream_factory: null|StreamFactoryInterface|string, http_telemetry: bool, session_storage: ?StoreInterface, session_storage_prefix: ?string, cookie_secret: ?string, cookie_domain: ?string, cookie_expires: int, cookie_path: string, cookie_secure: bool, cookie_same_site: ?string, persist_user: bool, persist_id_token: bool, persist_access_token: bool, persist_refresh_token: bool, transient_storage: ?StoreInterface, transient_storage_prefix: ?string, query_user_info: bool, management_token: ?string, management_token_cache: ?CacheItemPoolInterface, event_listener_provider: null|ListenerProviderInterface|string, client_assertion_signing_key: null|OpenSSLAsymmetricKey|string, client_assertion_signing_algorithm: string, pushed_authorization_request: bool, backchannel_logout_cache: ?CacheItemPoolInterface, backchannel_logout_expires: int} $sdkConfig
         */
        $tokenCache = $sdkConfig['token_cache'] ?? 'cache.app';

        if (! $tokenCache instanceof CacheItemPoolInterface) {
            $tokenCache = new Reference(id: $tokenCache);
        }

        $managementTokenCache = $sdkConfig['management_token_cache'] ?? 'cache.app';

        if (! $managementTokenCache instanceof CacheItemPoolInterface) {
            $managementTokenCache = new Reference(id: $managementTokenCache);
        }

        $backchannelLogoutCache = $sdkConfig['backchannel_logout_cache'] ?? 'cache.app';

        if (! $backchannelLogoutCache instanceof CacheItemPoolInterface) {
            $backchannelLogoutCache = new Reference(id: $backchannelLogoutCache);
        }

        $transientStorage = $sdkConfig['transient_storage'] ?? 'auth0.store_transient';

        if (! $transientStorage instanceof StoreInterface) {
            $transientStorage = new Reference(id: $transientStorage);
        }

        $sessionStorage = $sdkConfig['session_storage'] ?? 'auth0.store_session';

        if (! $sessionStorage instanceof StoreInterface) {
            $sessionStorage = new Reference(id: $sessionStorage);
        }

        $transientStoragePrefix = $sdkConfig['transient_storage_prefix'] ?? 'auth0_transient';
        $sessionStoragePrefix = $sdkConfig['session_storage_prefix'] ?? 'auth0_session';

        $eventListenerProvider = $sdkConfig['event_listener_provider'] ?? null;

        if (! $eventListenerProvider instanceof ListenerProviderInterface && '' !== $eventListenerProvider && null !== $eventListenerProvider) {
            $eventListenerProvider = new Reference(id: $eventListenerProvider);
        }

        $httpClient = $sdkConfig['http_client'] ?? null;

        if (! $httpClient instanceof ClientInterface && '' !== $httpClient && null !== $httpClient) {
            $httpClient = new Reference(id: $httpClient);
        }

        $httpRequestFactory = $sdkConfig['http_request_factory'] ?? null;

        if (! $httpRequestFactory instanceof RequestFactoryInterface && '' !== $httpRequestFactory && null !== $httpRequestFactory) {
            $httpRequestFactory = new Reference(id: $httpRequestFactory);
        }

        $httpResponseFactory = $sdkConfig['http_response_factory'] ?? null;

        if (! $httpResponseFactory instanceof ResponseFactoryInterface && '' !== $httpResponseFactory && null !== $httpResponseFactory) {
            $httpResponseFactory = new Reference(id: $httpResponseFactory);
        }

        $httpStreamFactory = $sdkConfig['http_stream_factory'] ?? null;

        if (! $httpStreamFactory instanceof StreamFactoryInterface && '' !== $httpStreamFactory && null !== $httpStreamFactory) {
            $httpStreamFactory = new Reference(id: $httpStreamFactory);
        }

        $audiences = $sdkConfig['audiences'] ?? [];
        $organizations = $sdkConfig['organizations'] ?? [];
        $scopes = $sdkConfig['scopes'] ?? [];

        if ([] === $audiences) {
            $audiences = null;
        }

        if ([] === $organizations) {
            $organizations = null;
        }

        if ([] === $scopes) {
            $scopes = null;
        }

        $configurator->services()
            ->set(id: 'auth0.configuration', class: SdkConfiguration::class)
            ->arg(key: '$configuration', value: null)
            ->arg(key: '$strategy', value: $sdkConfig['strategy'])
            ->arg(key: '$domain', value: $sdkConfig['domain'])
            ->arg(key: '$customDomain', value: $sdkConfig['custom_domain'])
            ->arg(key: '$clientId', value: $sdkConfig['client_id'])
            ->arg(key: '$redirectUri', value: $sdkConfig['redirect_uri'])
            ->arg(key: '$clientSecret', value: $sdkConfig['client_secret'])
            ->arg(key: '$audience', value: $audiences)
            ->arg(key: '$organization', value: $organizations)
            ->arg(key: '$usePkce', value: true)
            ->arg(key: '$scope', value: $scopes)
            ->arg(key: '$responseMode', value: 'query')
            ->arg(key: '$responseType', value: 'code')
            ->arg(key: '$tokenAlgorithm', value: $sdkConfig['token_algorithm'] ?? Token::ALGO_RS256)
            ->arg(key: '$tokenJwksUri', value: $sdkConfig['token_jwks_uri'])
            ->arg(key: '$tokenMaxAge', value: $sdkConfig['token_max_age'])
            ->arg(key: '$tokenLeeway', value: $sdkConfig['token_leeway'] ?? 60)
            ->arg(key: '$tokenCache', value: $tokenCache)
            ->arg(key: '$tokenCacheTtl', value: $sdkConfig['token_cache_ttl'])
            ->arg(key: '$httpClient', value: $httpClient)
            ->arg(key: '$httpMaxRetries', value: $sdkConfig['http_max_retries'])
            ->arg(key: '$httpRequestFactory', value: $httpRequestFactory)
            ->arg(key: '$httpResponseFactory', value: $httpResponseFactory)
            ->arg(key: '$httpStreamFactory', value: $httpStreamFactory)
            ->arg(key: '$httpTelemetry', value: $sdkConfig['http_telemetry'])
            ->arg(key: '$sessionStorage', value: $sessionStorage)
            ->arg(key: '$sessionStorageId', value: $sessionStoragePrefix)
            ->arg(key: '$cookieSecret', value: $sdkConfig['cookie_secret'])
            ->arg(key: '$cookieDomain', value: $sdkConfig['cookie_domain'])
            ->arg(key: '$cookieExpires', value: $sdkConfig['cookie_expires'])
            ->arg(key: '$cookiePath', value: $sdkConfig['cookie_path'])
            ->arg(key: '$cookieSameSite', value: $sdkConfig['cookie_same_site'])
            ->arg(key: '$cookieSecure', value: $sdkConfig['cookie_secure'])
            ->arg(key: '$persistUser', value: true)
            ->arg(key: '$persistIdToken', value: true)
            ->arg(key: '$persistAccessToken', value: true)
            ->arg(key: '$persistRefreshToken', value: true)
            ->arg(key: '$transientStorage', value: $transientStorage)
            ->arg(key: '$transientStorageId', value: $transientStoragePrefix)
            ->arg(key: '$queryUserInfo', value: false)
            ->arg(key: '$managementToken', value: $sdkConfig['management_token'])
            ->arg(key: '$managementTokenCache', value: $managementTokenCache)
            ->arg(key: '$eventListenerProvider', value: $eventListenerProvider)
            ->arg(key: '$backchannelLogoutCache', value: $backchannelLogoutCache)
            ->arg(key: '$backchannelLogoutExpires', value: $sdkConfig['backchannel_logout_expires']);

        $configurator->services()
            ->set(id: 'auth0', class: Service::class)
            ->arg(key: '$configuration', value: new Reference(id: 'auth0.configuration'))
            ->arg(key: '$requestStack', value: new Reference(id: 'request_stack'))
            ->arg(key: '$logger', value: new Reference(id: 'logger'))
            ->tag(name: 'routing.condition_service');

        $configurator->services()
            ->set(id: 'auth0.authenticator', class: Authenticator::class)
            ->arg(key: '$configuration', value: $config['authenticator'] ?? [])
            ->arg(key: '$service', value: new Reference(id: 'auth0'))
            ->arg(key: '$router', value: new Reference(id: 'router'))
            ->arg(key: '$logger', value: new Reference(id: 'logger'))
            ->tag(name: 'security.authenticator');

        $configurator->services()
            ->set(id: 'auth0.store_session', class: SessionStore::class)
            ->arg(key: '$namespace', value: $sessionStoragePrefix)
            ->arg(key: '$requestStack', value: new Reference(id: 'request_stack'))
            ->arg(key: '$logger', value: new Reference(id: 'logger'));

        $configurator->services()
            ->set(id: 'auth0.store_transient', class: SessionStore::class)
            ->arg(key: '$namespace', value: $transientStoragePrefix)
            ->arg(key: '$requestStack', value: new Reference(id: 'request_stack'))
            ->arg(key: '$logger', value: new Reference(id: 'logger'));

        $configurator->services()
            ->set(id: 'auth0.authorizer', class: Authorizer::class)
            ->arg(key: '$configuration', value: $config['authorizer'] ?? [])
            ->arg(key: '$service', value: new Reference(id: 'auth0'))
            ->arg(key: '$logger', value: new Reference(id: 'logger'));

        $configurator->services()
            ->set(id: AuthenticationController::class)
            ->arg(key: '$authenticator', value: new Reference(id: 'auth0.authenticator'))
            ->arg(key: '$router', value: new Reference(id: 'router'))
            ->call(method: 'setContainer', arguments: [new Reference(id: 'service_container')])
            ->tag(name: 'controller.service_arguments');

        $configurator->services()
            ->set(id: UserProvider::class)
            ->arg(key: '$service', value: new Reference(id: 'auth0'));
    }
}
