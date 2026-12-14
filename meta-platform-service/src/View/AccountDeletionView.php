<?php

declare(strict_types=1);

namespace App\View;

/**
 * Renders HTML pages for Player Account & Data Deletion and Meta Deletion Status lookup.
 * All dynamic outputs are strictly HTML-escaped and rely solely on external static assets under /assets/.
 */
final class AccountDeletionView
{
    public static function renderPortal(
        string $csrfToken,
        ?string $errorMessage = null,
        ?array $deletionResult = null
    ): string {
        $csrfEsc = self::e($csrfToken);
        $errorBlock = '';
        if ($errorMessage !== null && $errorMessage !== '') {
            $errorBlock = '<div class="alert alert-error" role="alert">' . self::e($errorMessage) . '</div>';
        }

        $successBlock = '';
        if (is_array($deletionResult)) {
            $codeEsc = self::e((string) ($deletionResult['confirmation_code'] ?? ''));
            $completedEsc = self::e((string) ($deletionResult['completed_at'] ?? ''));
            $statusHref = '/deletion-status?code=' . rawurlencode((string) ($deletionResult['confirmation_code'] ?? ''));
            $successBlock = <<<HTML
<section class="alert alert-success" role="status">
  <h2>Account &amp; Meta Data Deletion Completed</h2>
  <p>Your linked account profile and Meta Platform Data have been permanently erased.</p>
  <dl class="meta-kv">
    <dt>Confirmation Code</dt>
    <dd><code>{$codeEsc}</code></dd>
    <dt>Completed At (UTC)</dt>
    <dd>{$completedEsc}</dd>
    <dt>Status Receipt</dt>
    <dd><a href="{$statusHref}">View Deletion Receipt</a></dd>
  </dl>
</section>
HTML;
        }

        return <<<HTML
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Account &amp; Meta Data Deletion</title>
  <link rel="stylesheet" href="/assets/deletion.css">
</head>
<body>
  <main class="container">
    <header class="card-header">
      <h1>Player Account &amp; Data Deletion</h1>
      <p class="subtitle">Permanent self-service removal for linked game accounts and Meta Platform Data</p>
    </header>

    {$errorBlock}
    {$successBlock}

    <section class="panel">
      <h2>What Gets Deleted</h2>
      <ul>
        <li><strong>Deleted immediately:</strong> Your linked player record, encrypted Meta App-Scoped User ID (ASID), display name, email, and active game sessions.</li>
        <li><strong>Retained solely for legal/security compliance:</strong> Non-reversible cryptographic hashes in deletion receipts and redacted audit logs (auto-purged after retention expiry).</li>
        <li><strong>Verification required:</strong> For your protection, you must authenticate with an active in-game session token, Facebook Access Token, or iOS Limited Login OIDC JWT. Plain user IDs alone are never accepted.</li>
      </ul>
    </section>

    <section class="panel">
      <h2>Request Permanent Deletion</h2>
      <form id="deletion-form" method="post" action="/account-deletion">
        <input type="hidden" name="csrf_token" value="{$csrfEsc}">

        <div class="field">
          <label for="auth_type">Verification Method</label>
          <select id="auth_type" name="auth_type">
            <option value="session_token">Active In-Game Session Token</option>
            <option value="graph_access_token">Facebook Login Access Token</option>
            <option value="oidc_limited_login">iOS Limited Login JWT (OIDC)</option>
          </select>
        </div>

        <div class="field token-group" data-for="session_token">
          <label for="session_token">Session Token</label>
          <textarea id="session_token" name="session_token" rows="3" autocomplete="off" placeholder="Paste your verified game session token"></textarea>
        </div>

        <div class="field token-group is-hidden" data-for="graph_access_token">
          <label for="access_token">Facebook Access Token</label>
          <textarea id="access_token" name="access_token" rows="3" autocomplete="off" placeholder="Paste Facebook user access token"></textarea>
        </div>

        <div class="field token-group is-hidden" data-for="oidc_limited_login">
          <label for="authentication_token">iOS Limited Login AuthenticationToken (JWT)</label>
          <textarea id="authentication_token" name="authentication_token" rows="3" autocomplete="off" placeholder="Paste OIDC RS256 JWT"></textarea>
          <label for="nonce" class="sub-label">Nonce (if bound during sign-in)</label>
          <input id="nonce" name="nonce" type="text" autocomplete="off" placeholder="Optional OIDC nonce">
        </div>

        <div class="field">
          <label for="confirm_phrase">Type <code>DELETE</code> to confirm permanent erasure</label>
          <input id="confirm_phrase" name="confirm_phrase" type="text" required autocomplete="off" pattern="DELETE" placeholder="DELETE">
        </div>

        <button type="submit" class="btn-danger">Permanently Delete My Account &amp; Data</button>
      </form>
    </section>

    <section class="panel">
      <h2>Check Existing Deletion Receipt</h2>
      <form method="get" action="/deletion-status" class="inline-form">
        <label for="lookup_code" class="sr-only">Confirmation Code</label>
        <input id="lookup_code" name="code" type="text" required placeholder="del_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx">
        <button type="submit" class="btn-secondary">Check Status</button>
      </form>
    </section>
  </main>
  <script src="/assets/deletion.js" defer></script>
</body>
</html>
HTML;
    }

    /**
     * @param ?array{confirmation_code: string, status: string, requested_at: string, completed_at: ?string} $record
     */
    public static function renderStatusPage(string $requestedCode, ?array $record): string
    {
        $codeEsc = self::e($requestedCode);

        if ($record === null) {
            $body = <<<HTML
<div class="alert alert-error" role="alert">
  <h2>Deletion Receipt Not Found</h2>
  <p>No completed or pending deletion request matched confirmation code <code>{$codeEsc}</code>.</p>
</div>
HTML;
        } else {
            $recCode = self::e($record['confirmation_code']);
            $status = self::e($record['status']);
            $reqAt = self::e($record['requested_at']);
            $compAt = self::e((string) ($record['completed_at'] ?? 'Pending'));
            $body = <<<HTML
<section class="panel">
  <h2>Deletion Request Status</h2>
  <dl class="meta-kv">
    <dt>Confirmation Code</dt>
    <dd><code>{$recCode}</code></dd>
    <dt>Status</dt>
    <dd><span class="badge-ok">{$status}</span></dd>
    <dt>Requested At (UTC)</dt>
    <dd>{$reqAt}</dd>
    <dt>Completed At (UTC)</dt>
    <dd>{$compAt}</dd>
  </dl>
  <p class="note">All linked profile records and Meta Platform Data associated with this account have been erased from active storage.</p>
</section>
HTML;
        }

        return <<<HTML
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Deletion Request Status</title>
  <link rel="stylesheet" href="/assets/deletion.css">
</head>
<body>
  <main class="container">
    <header class="card-header">
      <h1>Meta &amp; Player Data Deletion Status</h1>
    </header>
    {$body}
    <p><a href="/account-deletion">&larr; Back to Account Deletion Portal</a></p>
  </main>
</body>
</html>
HTML;
    }

    private static function e(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}
