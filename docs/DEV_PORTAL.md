# Developer portal (dauth.ai-spbholding.ru)

The dev portal lets application developers configure a **single** OAuth client for local testing without admin dashboard access.

## Domains

| Host | Role |
|------|------|
| `auth.ai-spbholding.ru` | Admin dashboard (create dev keys) |
| `dauth.ai-spbholding.ru` | Dev portal UI (`/dashboard/<client_id>`) + full OAuth API mirror |
| `auth.24ai-spbconsult.ru` | Canonical OIDC issuer (`SERVER__ISSUER`) |

Use `https://dauth.ai-spbholding.ru` as the OAuth base URL in local apps. JWT `iss` remains `https://auth.24ai-spbconsult.ru`.

## Admin workflow

1. Sign in to the admin dashboard.
2. **Clients** → **Dev key** on a row, or **Dev keys** → **New dev key** (optionally with preset `client_id`).
3. Copy the one-time key and dashboard URL for the developer.

## Developer workflow

1. Open `https://dauth.ai-spbholding.ru/dashboard/<client_id>?key=...`
2. If the key has no linked client yet, complete the setup wizard (client type, redirect URL, scopes).
3. Configure redirect URIs (including `http://localhost:...`), MFA policy, embedded iframe settings.
4. Point the local app at dauth OAuth endpoints (shown on the edit page).

## Environment

```env
AUTH__DEV_PORTAL_ENABLED=true
AUTH__DEV_PORTAL_HOST=dauth.ai-spbholding.ru
AUTH__DEV_PORTAL_AUDIENCE=auth-dev-portal
AUTH__DEV_PORTAL_SESSION_TTL_SECONDS=28800
CORS__ALLOWED_ORIGINS=...,https://dauth.ai-spbholding.ru
```

## Deploy checklist

1. DNS `dauth.ai-spbholding.ru` → server.
2. TLS: `certbot certonly --nginx -d dauth.ai-spbholding.ru` (or webroot).
3. Deploy release with `frontend-dev-portal/` and run migration `0022_client_dev_portal_keys.sql`.
4. Set env vars above; reload backend and nginx.
5. Verify: `curl -sS https://dauth.ai-spbholding.ru/.well-known/openid-configuration`
6. Create a test dev key in admin UI and open the dashboard URL.

## API (dev portal host only)

| Method | Path | Auth |
|--------|------|------|
| POST | `/dev-portal/session` | Plaintext key in body |
| GET | `/dev-portal/session` | Bearer dev portal JWT |
| GET/PUT | `/dev-portal/clients/:client_id` | Bearer |
| POST | `/dev-portal/clients` | Bearer (key without client) |
| POST | `/dev-portal/clients/:client_id/rotate-secret` | Bearer |

Admin key management: `/admin/dev-portal-keys`, `/admin/clients/:id/dev-portal-key`.
