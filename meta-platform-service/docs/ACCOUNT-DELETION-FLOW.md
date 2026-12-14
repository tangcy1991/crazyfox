# Demo Account & Data Deletion Flow

This demo illustrates self-service account deletion and Meta data-deletion callbacks:

## 1. Endpoints & Web Pages
- **Web Portal (`GET /account-deletion`, `POST /account-deletion`)**:
  - HTML form for exploring the deletion flow. A deployed integration would need its own HTTPS URL.
  - Enforces strict Content-Security-Policy (`script-src 'self'`, `frame-ancestors 'none'`), stateless HMAC CSRF tokens, and explicit `DELETE` phrase confirmation.
  - Never accepts an unverified player ID or email alone (prevents IDOR unauthorized deletions); requires one of:
    1. Signed in-game `session_token` (issued after verified login)
    2. Facebook `access_token` (re-verified via Meta `/debug_token`)
    3. iOS Limited Login OIDC `authentication_token` (re-verified via Meta RS256 JWKS + `nonce`)
- **In-Game API (`POST /api/v1/account/delete`)**:
  - Accepts `Authorization: Bearer <session_token>` + `{"confirm_phrase":"DELETE"}` so players can also trigger permanent deletion directly inside the game client, or open `/account-deletion` in a web browser.
- **Meta Automatic Callback (`POST /api/v1/meta/callbacks/data-deletion`)**:
  - Verifies Meta `signed_request` (`HMAC-SHA256`), atomically erases user records, and returns:
    - `url`: `https://<your-domain>/deletion-status?code=del_...`
    - `confirmation_code`: `del_...`
- **Deletion Status Page & JSON API**:
  - `GET /deletion-status?code=del_...` (human-readable HTML receipt page)
  - `GET /api/v1/meta/deletion-status?code=del_...` (JSON status endpoint)

## 2. Demo scope
Deletion covers the tables implemented in this repository, not external game accounts, inventory, payment records or other services. `META_PUBLIC_BASE_URL` determines receipt links. Use isolated data when exploring `bin/purge_expired.php` and the retention settings.
