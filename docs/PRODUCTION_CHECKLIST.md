# Production checklist — AuthService

## Secrets and keys
- [ ] No secrets or `.pem` files in the repository; use Vault / cloud secret manager
- [ ] `AUTH__JWT_*` and `AUTH__COOKIE_SECRET` (≥32 bytes) from secure generation
- [ ] `TOTP__ENCRYPTION_KEY_B64` decodes to 32 bytes; stored in HSM/secret store
- [ ] `CORS__ALLOWED_ORIGINS` set to real dashboard/admin origins (comma-separated), including Mail SPA `https://mail.24ai-spbconsult.ru` when that site uses embedded login or credentialed calls to Auth
- [ ] Dual API hostnames: nginx terminates TLS for every public API `server_name`; `SERVER__ISSUER` matches the canonical host (e.g. `https://auth.24ai-spbconsult.ru`) so discovery and JWT `iss` stay consistent
- [ ] `AUTH__ADMIN_API_AUDIENCE` matches dashboard `VITE_DEFAULT_AUDIENCE`
- [ ] Optional: `METRICS__BYPASS_TOKEN` and require `Authorization: Bearer` on `/metrics`
- [ ] `OIDC__LOGIN_URL` set for browser `GET /authorize` flow when not using API-only
- [ ] `OIDC__CLIENT_MFA_ENFORCE` aligned with rollout (default `true`: per-client TOTP required on login/OIDC when client policy is `required`)

## Database
- [ ] Migrations `0001`–`0021` applied in order (latest: `0021` `password_reset_tokens`)
- [ ] Backups and tested restore
- [ ] No plaintext OAuth client secrets in DB (use `client_secret_argon2`; rotate old clients)

## OAuth / OIDC
- [ ] `.well-known/openid-configuration` matches deployed URLs (issuer, endpoints)
- [ ] `GET /authorize` tested with PKCE and redirect to `allowed_redirect_uris` only
- [ ] `POST /token` `authorization_code` and `refresh_token` grants tested; rotation verified
- [ ] Identity: `id_token` when `openid` in scope; `userinfo` with Bearer

## Hardening
- [ ] Copy [`.env.prod.example`](../.env.prod.example): HTTPS `SERVER__ISSUER`, explicit `CORS__ALLOWED_ORIGINS`, `SERVER__X_FRAME_OPTIONS_DENY=true` (embedded `/embedded-login` still works via CSP `frame-ancestors`), `AUTH__TRUST_X_FORWARDED_FOR=true` behind nginx
- [ ] Optional: `AUTH__ADMIN_REQUIRE_STEP_UP_MFA=true` — mutating `/admin/*` needs `X-Step-Up-Token` (mfa-stepup JWT from login MFA)
- [ ] Optional: `AUTH__LOGIN_CAPTCHA_AFTER_FAILURES=5` — `GET /auth/captcha` + captcha fields on login after repeated failures
- [ ] Nginx: `client_max_body_size 2m`, `limit_req` on `/auth/login`, `/api/login`, `/oauth2/token`; `/events` proxied for dashboard SSE ([`deploy/nginx/authservice-prod.conf`](../deploy/nginx/authservice-prod.conf))
- [ ] Dashboard SSE: `POST /admin/sse-ticket` (admin Bearer) then `EventSource(/events?ticket=...)` (see `dashboard-ui/src/hooks/use-sse.ts`)
- [ ] Rate limits and WAF in front of `/auth/*`, `/token`
- [ ] TLS termination with HSTS at edge
- [ ] Structured logs (JSON) + log aggregation; no PII in `error` JSON bodies
- [ ] Alerts: auth failure spikes, refresh reuse, DB/RDS errors

## UI (dashboard)
- [ ] `VITE_API_BASE_URL` and `VITE_DEFAULT_AUDIENCE` point to production
- [ ] `VITE_ENV_NAME=production` (or `staging`) for login banner
- [ ] Nginx/edge: TLS, optional CSP, frame deny

## Embedded iframe (`/embedded-login`)
- [ ] Client has `embedded_login_enabled`, parent origins, and registration flags as intended (for Mail: **Parent origins** must include the exact embedding origin, e.g. `https://mail.24ai-spbconsult.ru`)
- [ ] **`mfa_policy = required` + `allow_client_totp_enrollment = true`**: new registration does not create a `users` row until email code **and** client TOTP verify; response includes `registration_mode: pending_mfa_required` then enrollment JWT after email verify
- [ ] **`mfa_policy = required` + `allow_client_totp_enrollment = false`**: `POST /api/register` returns `MFA_ENROLLMENT_DISABLED` (configure client before rollout)
- [ ] **`mfa_policy` optional/off**: registration stays email-verify → tokens (no mandatory client TOTP setup in iframe)
- [ ] Login for existing users with `required`: password step then client TOTP step-up as before
- [ ] Negative paths: wrong email code, expired pending row, invalid enrollment JWT, resend-code for pending vs existing user

## User APIs (production)
- [ ] Password reset: `POST /auth/password-reset/request`, `POST /auth/password-reset/confirm` (wire email delivery for reset token out-of-band)
- [ ] Self-service sessions: `GET /auth/sessions`, `DELETE /auth/sessions/:id` (Bearer user token, not admin)

## Server update (after copying a new release tarball)

From the release directory on the server (contains `bin/`, `migrations/`, `scripts/`, `.env`):

```bash
chmod +x scripts/deploy-update.sh
# API + dashboard on same host (nginx :5173 or :3000):
DASHBOARD_URL=https://auth.ai-spbholding.ru ./scripts/deploy-update.sh

# API-only host (no local dashboard):
CHECK_DASHBOARD=0 SYSTEMD_UNIT=authservice.service ./scripts/deploy-update.sh
```

The script applies all `migrations/*.sql` (idempotent), restarts systemd if configured, waits for `/health`, then runs checks.

## Runbooks
- [ ] Key rotation: add JWKS `kid`, deploy, wait for max access TTL, remove old `kid`
- [ ] Client secret rotation: create new, update RPs, revoke old
- [ ] Incident: global refresh revoke SQL / admin tooling documented

## Dashboard 2FA (TOTP login)
- [ ] `REDIS__URL` reachable from backend; password login with 2FA enabled must not return `mfa_required` if Redis is down (expect 500 instead)
- [ ] After password login, Redis key `{REDIS__PREFIX}:mfa_su:{jti}` exists until `POST /auth/login/mfa` (TTL ≈ `TOTP__MFA_STEP_UP_TTL_SECONDS`, default 300s)
- [ ] `POST /auth/login/mfa` errors are actionable: `mfa_totp_invalid`, `mfa_step_up_expired_or_used`, `mfa_step_up_invalid` (not generic `unauthorized` only)
- [ ] `TOTP__ENCRYPTION_KEY_B64` unchanged since users enrolled; issuer/email in authenticator matches `TOTP__ISSUER_NAME` + user email

## Load and chaos
- [ ] Sustained load on `/token` and `/auth/login`
- [ ] Redis/Postgres failure modes (degraded / fail closed)

See also [SECRETS_AND_KEYS.md](SECRETS_AND_KEYS.md).
