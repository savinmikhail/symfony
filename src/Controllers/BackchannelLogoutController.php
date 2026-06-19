<?php

declare(strict_types=1);

namespace Auth0\Symfony\Controllers;

use Auth0\SDK\Auth0;
use Auth0\Symfony\Contracts\Controllers\AuthenticationControllerInterface;
use Auth0\Symfony\Security\Authenticator;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\{Request, Response};
use Throwable;

use function is_string;

final class BackchannelLogoutController extends AbstractController implements AuthenticationControllerInterface
{
    public function __construct(
        private Authenticator $authenticator,
    ) {
    }

    /**
     * @psalm-suppress InternalMethod
     *
     * @param Request $request
     */
    public function handle(Request $request): Response
    {
        if ('POST' !== $request->getMethod()) {
            return new Response(status: Response::HTTP_METHOD_NOT_ALLOWED);
        }

        $logoutToken = $request->request->get(key: 'logout_token');

        if (! is_string($logoutToken)) {
            return new Response(status: Response::HTTP_BAD_REQUEST);
        }

        $logoutToken = trim($logoutToken);

        if ('' === $logoutToken) {
            return new Response(status: Response::HTTP_BAD_REQUEST);
        }

        try {
            $this->getSdk()->handleBackchannelLogout(logoutToken: $logoutToken);
        } catch (Throwable $throwable) {
            return new Response(content: $throwable->getMessage(), status: Response::HTTP_BAD_REQUEST);
        }

        return new Response(status: Response::HTTP_OK);
    }

    private function getSdk(): Auth0
    {
        return $this->authenticator->service->getSdk();
    }
}
