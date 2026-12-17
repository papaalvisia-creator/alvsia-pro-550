# Unaux RSA Operation Grant contract

Aligned to the upgraded Unaux panel contract, not the legacy ALVSIA-R4 proof format.

- Endpoint: `/api/operation_grant.php`
- Request: POST JSON `session_token`, `hwid`, `build_id`, `operation`, `request_id`.
- Response: `status=ok` and compact `grant_token` JWT.
- Algorithm: RS256; KID `alvsia-unaux-rsa1`; Build ID `ALVSIA-UNaux-20261028-RSA1`; issuer `https://alvsiapanel.unaux.com`; audience `com.alvsia.pro`.
- TTL: maximum 180 seconds.
- The APK verifies signature, issuer, audience, KID, build, operation, time window, session hash, and device hash.
- Client-side grant proofs are cleared after each dispatched submenu call. This limits accidental reuse in the normal app flow; it is not a substitute for server-side authorization or a hardware-backed trust boundary.

## Required deployment protections

1. Prefer storing `operation_grant_private.pem` outside the public web root and configure an absolute filesystem path with `ALVSIA_GRANT_PRIVATE_KEY_PATH` (also accepts the legacy `OPERATION_GRANT_PRIVATE_KEY_FILE`).
2. If the host forces the key to remain under `api/.private/`, upload the included `.private/.htaccess` and the parent `api/.htaccess` unchanged. The private directory must return HTTP 403 or 404 for direct web requests.
3. Never commit `operation_grant_private.pem`, `config.php`, live database credentials, or a live auth adapter.
4. Confirm the private key's RSA modulus matches the pinned public modulus. The endpoint performs this check before signing.
5. Confirm the server operation allowlist includes every route tested by `tests/test_operation_grant_catalog.py`.
6. Confirm the host supports the required PHP OpenSSL and MySQLi features and that the rate-limit/audit tables are writable.

## Deployment verification

After upload, perform only read-only checks:
- GET `/api/operation_grant.php` should return `405 method_not_allowed` with `Allow: POST`.
- GET `/api/.private/operation_grant_private.pem` must return `403` or `404`, never key contents.
- GET `/api/config.php` must not disclose PHP source or configuration.
- An unauthenticated POST must fail closed and must not issue a JWT.
- A valid test account/device should receive a grant only for an allowlisted operation.

Runtime compatibility with the live hosting and database must be verified after deployment; CI cannot prove the live host. Do not declare the server secure until these checks have been completed on the actual Unaux deployment.
