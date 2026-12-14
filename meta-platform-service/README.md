# Meta Platform Service Demo (PHP 8.2+ / MySQL 8.0+)

Demo for **Facebook Login**, **iOS Limited Login (OIDC JWT)**, **encrypted user storage**, **data deletion callbacks**, **redacted audit logging**, and **dependency updates**. Intended for local exploration and integration testing; not a deployed production service.

## GitHub / Dependabot setup

The repository-root [Dependabot configuration](../.github/dependabot.yml) includes this subdirectory's Composer and Docker dependencies, and GitHub Actions. The [demo workflow](../.github/workflows/meta-platform-service.yml) checks PHP, locked dependencies and the container. Enable repository-level alerts and security updates separately. Update PRs are not automatically merged. See [development checks](docs/DEVELOPMENT.md). Never commit real credentials.

## Endpoints

- `POST /api/v1/auth/facebook/login`
  - Standard Graph Token: `{"auth_type":"graph_access_token","access_token":"..."}` (verifies `/debug_token`, fetches minimized `id`, `name`, `picture`, and syncs mutual `/me/friends` when `user_friends` scope is granted)
  - iOS Limited Login JWT: `{"auth_type":"oidc_limited_login","authentication_token":"...","nonce":"..."}` (verifies OIDC RS256 JWT + JWKS; Graph `/me/friends` is intentionally skipped in Limited Login mode)
  - Returns internal short-lived signed session token, `meta_user_id`, `display_name`, `avatar_url`, and friend sync status; **never persists Meta access tokens**.
- `POST /api/v1/auth/logout`
  - Authenticated by `Authorization: Bearer <session_token>`; revokes the current session `jti` immediately.
- `GET /api/v1/account/profile`
  - Authenticated by `Authorization: Bearer <session_token>`; returns decrypted player `meta_user_id`, `display_name`, `avatar_url`, and non-expired mutual `friends` list (joined with active registered player IDs).
- `POST /api/v1/account/friends/sync`
  - Authenticated by `Authorization: Bearer <session_token>` + `{"access_token":"..."}`; refreshes mutual Facebook friends (requires `user_friends` scope and enforces `https://graph.facebook.com` pagination host allowlist).
- `POST /api/v1/meta/callbacks/deauthorize`
  - Verifies `signed_request` (`HMAC-SHA256`), marks user `deauthorized`, scrubs optional PII (`display_name_enc`, `email_enc`).
- `POST /api/v1/meta/callbacks/data-deletion`
  - Verifies `signed_request` (`HMAC-SHA256`), erases user row inside DB transaction, records receipt, returns `{"url":".../deletion-status?code=del_...","confirmation_code":"del_..."}`.
- `GET /account-deletion` & `POST /account-deletion`
  - Player self-service account & data deletion HTML portal (CSRF-protected, strict CSP, verifies `session_token`, Facebook `access_token`, or iOS Limited Login OIDC JWT + explicit `DELETE` confirmation).
- `POST /api/v1/account/delete`
  - In-game / API endpoint for verified player self-service deletion (`Authorization: Bearer <session_token>` + `{"confirm_phrase":"DELETE"}`).
- `GET /deletion-status?code=del_...` & `GET /api/v1/meta/deletion-status?code=del_...`
  - Returns deletion confirmation status page (HTML) and JSON receipt respectively.
- `GET /healthz`
  - Health probe.

## Implementation overview

1. **Zero Trust on Client Claims**: Rejects client-supplied user IDs; verifies `app_id` in `/debug_token` or `iss`/`aud`/`nonce`/RS256 JWKS signature in OIDC JWT.
2. **Encryption at Rest**: `meta_asid`, `display_name`, and `email` are encrypted with `AES-256-GCM` + per-column AAD (`meta_users:<column>`). Lookups use an independent `HMAC-SHA256` blind index (`meta_asid_hash`).
3. **Log Redaction**: `AuditLogger` hashes actor/IP identifiers and strips sensitive fields (`access_token`, `signed_request`, `email`, `name`, `nonce`) before writing to `compliance_audit_logs`.
4. **Data Minimization & Retention**: Only whitelisted fields (`META_ALLOWED_FIELDS`) are fetched; `bin/purge_expired.php` purges inactive/deauthorized accounts past `DATA_RETENTION_DAYS`.

## Local setup

1. Copy `.env.example` to `.env` and generate 3 distinct 32-byte base64 keys.
2. Apply `database/schema.mysql.sql` on a local MySQL 8.0+ database.
3. Run `composer install`, then `composer audit`.
4. Run tests: `php tests/run_tests.php` (requires PDO SQLite). Tests use isolated data, mocked HTTP responses and test-only credentials.
5. For local exploration, run `php -S 127.0.0.1:8080 -t public public/index.php` and open `/healthz` or `/account-deletion`. Do not use the PHP development server for production or send real user tokens over a non-HTTPS connection.
6. To explore retention cleanup on local demo data, run `php bin/purge_expired.php` with the configured retention settings.
