<?php

declare(strict_types=1);

namespace App\Controller;

use App\Http\HtmlResponse;
use App\Http\JsonResponse;
use App\Http\Request;
use App\Security\CsrfTokenService;
use App\Service\MetaAuthService;
use App\Service\MetaComplianceService;
use App\View\AccountDeletionView;

/**
 * HTTP router and request/response boundary for Meta login, callbacks, and player deletion portal.
 */
final class MetaController
{
    private MetaAuthService $authService;
    private MetaComplianceService $complianceService;
    private CsrfTokenService $csrf;

    public function __construct(
        MetaAuthService $authService,
        MetaComplianceService $complianceService,
        CsrfTokenService $csrf
    ) {
        $this->authService = $authService;
        $this->complianceService = $complianceService;
        $this->csrf = $csrf;
    }

    /**
     * @return JsonResponse|HtmlResponse
     */
    public function dispatch(Request $request)
    {
        if ($request->method === 'GET' && $request->path === '/healthz') {
            return new JsonResponse(200, array('status' => 'ok'));
        }

        if ($request->method === 'GET' && $request->path === '/account-deletion') {
            return new HtmlResponse(200, AccountDeletionView::renderPortal($this->csrf->issue()));
        }

        if ($request->method === 'POST' && $request->path === '/account-deletion') {
            $csrfToken = isset($request->post['csrf_token']) ? (string) $request->post['csrf_token'] : '';
            if (!$this->csrf->verify($csrfToken)) {
                return new HtmlResponse(
                    403,
                    AccountDeletionView::renderPortal($this->csrf->issue(), 'Invalid or expired security token. Please refresh and try again.')
                );
            }

            try {
                $result = $this->complianceService->handlePlayerAccountDeletion($request->post, $request->clientIp);
                return new HtmlResponse(
                    200,
                    AccountDeletionView::renderPortal($this->csrf->issue(), null, $result)
                );
            } catch (\Throwable $e) {
                return new HtmlResponse(
                    400,
                    AccountDeletionView::renderPortal(
                        $this->csrf->issue(),
                        'Account verification or deletion confirmation failed. Check your credentials and type DELETE.'
                    )
                );
            }
        }

        if ($request->method === 'GET' && $request->path === '/deletion-status') {
            $code = isset($request->query['code']) ? (string) $request->query['code'] : '';
            $status = $this->complianceService->getDeletionStatus($code);
            return new HtmlResponse(
                $status === null ? 404 : 200,
                AccountDeletionView::renderStatusPage($code, $status)
            );
        }

        if ($request->method === 'POST' && $request->path === '/api/v1/auth/facebook/login') {
            try {
                $result = $this->authService->login($request->jsonBody(), $request->clientIp);
                return new JsonResponse(200, $result);
            } catch (\Throwable $e) {
                return new JsonResponse(401, array('error' => 'authentication_failed'));
            }
        }

        if ($request->method === 'POST' && $request->path === '/api/v1/auth/logout') {
            $bearer = $this->extractBearerToken($request);
            if ($bearer === '') {
                return new JsonResponse(401, array('error' => 'missing_bearer_token'));
            }
            try {
                $this->authService->logout($bearer, $request->clientIp);
                return new JsonResponse(200, array('status' => 'logged_out'));
            } catch (\Throwable $e) {
                return new JsonResponse(401, array('error' => 'unauthorized'));
            }
        }

        if ($request->method === 'GET' && $request->path === '/api/v1/account/profile') {
            $bearer = $this->extractBearerToken($request);
            if ($bearer === '') {
                return new JsonResponse(401, array('error' => 'missing_bearer_token'));
            }
            try {
                return new JsonResponse(200, $this->authService->getPlayerProfile($bearer));
            } catch (\Throwable $e) {
                return new JsonResponse(401, array('error' => 'unauthorized'));
            }
        }

        if ($request->method === 'POST' && $request->path === '/api/v1/account/friends/sync') {
            $bearer = $this->extractBearerToken($request);
            if ($bearer === '') {
                return new JsonResponse(401, array('error' => 'missing_bearer_token'));
            }
            $body = $request->jsonBody();
            $accessToken = isset($body['access_token']) ? (string) $body['access_token'] : '';
            if ($accessToken === '') {
                return new JsonResponse(400, array('error' => 'missing_access_token'));
            }
            try {
                return new JsonResponse(200, $this->authService->syncFriends($bearer, $accessToken, $request->clientIp));
            } catch (\Throwable $e) {
                return new JsonResponse(403, array('error' => 'friends_sync_denied'));
            }
        }

        if ($request->method === 'POST' && $request->path === '/api/v1/account/delete') {
            $payload = $request->jsonBody();
            $bearer = $this->extractBearerToken($request);
            if ($bearer !== '' && empty($payload['session_token'])) {
                $payload['session_token'] = $bearer;
                if (empty($payload['auth_type'])) {
                    $payload['auth_type'] = 'session_token';
                }
            }
            try {
                $result = $this->complianceService->handlePlayerAccountDeletion($payload, $request->clientIp);
                return new JsonResponse(200, $result);
            } catch (\Throwable $e) {
                return new JsonResponse(401, array('error' => 'account_deletion_denied'));
            }
        }

        if ($request->method === 'POST' && $request->path === '/api/v1/meta/callbacks/deauthorize') {
            $signedRequest = $this->extractSignedRequest($request);
            if ($signedRequest === '') {
                return new JsonResponse(400, array('error' => 'missing_signed_request'));
            }
            try {
                $result = $this->complianceService->handleDeauthorize($signedRequest, $request->clientIp);
                return new JsonResponse(200, $result);
            } catch (\Throwable $e) {
                return new JsonResponse(403, array('error' => 'invalid_signed_request'));
            }
        }

        if ($request->method === 'POST' && $request->path === '/api/v1/meta/callbacks/data-deletion') {
            $signedRequest = $this->extractSignedRequest($request);
            if ($signedRequest === '') {
                return new JsonResponse(400, array('error' => 'missing_signed_request'));
            }
            try {
                $result = $this->complianceService->handleDataDeletion($signedRequest, $request->clientIp);
                return new JsonResponse(200, $result);
            } catch (\Throwable $e) {
                return new JsonResponse(403, array('error' => 'invalid_signed_request'));
            }
        }

        if ($request->method === 'GET' && $request->path === '/api/v1/meta/deletion-status') {
            $code = isset($request->query['code']) ? (string) $request->query['code'] : '';
            $status = $this->complianceService->getDeletionStatus($code);
            if ($status === null) {
                return new JsonResponse(404, array('error' => 'deletion_request_not_found'));
            }
            return new JsonResponse(200, $status);
        }

        return new JsonResponse(404, array('error' => 'not_found'));
    }

    private function extractSignedRequest(Request $request): string
    {
        if (isset($request->post['signed_request'])) {
            return trim((string) $request->post['signed_request']);
        }
        $json = $request->jsonBody();
        if (isset($json['signed_request'])) {
            return trim((string) $json['signed_request']);
        }
        return '';
    }

    private function extractBearerToken(Request $request): string
    {
        $authHeader = $request->header('authorization');
        if (stripos($authHeader, 'Bearer ') === 0) {
            return trim(substr($authHeader, 7));
        }
        return '';
    }
}
