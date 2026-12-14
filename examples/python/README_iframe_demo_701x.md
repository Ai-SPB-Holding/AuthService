# Iframe login demos on ports 7010–7012 (Docker)

Three **client applications** with different Auth Service policies, each in its own container.

For a client created via the **developer portal** (not admin seed), use port **7013**: [README_dev_portal_7013.md](README_dev_portal_7013.md).

| Port | Policy | OAuth client settings |
|------|--------|------------------------|
| 7010 | Login only | `allow_user_registration=false`, `mfa_policy=off` |
| 7011 | Register + email code | `allow_user_registration=true`, `mfa_policy=off` |
| 7012 | Register + email + client TOTP | `allow_user_registration=true`, `mfa_policy=required` |

## Prerequisites

1. Auth Service running at `http://127.0.0.1:8080` (e.g. `docker compose up` in repo root).
2. `EMAIL__API_KEY_SECRET` set on Auth Service (for registration email on 7011/7012).
3. CORS on Auth Service includes `http://localhost:7010` … `7012` (see root `.env`).

## 1. Create three OAuth clients

### Option A — seed script

Log into the admin dashboard, copy the access token (JWT with `admin` role, `aud=auth-service`), then:

```bash
cd examples/python
chmod +x scripts/seed_iframe_clients.sh
export ADMIN_BEARER='eyJ...'
export TENANT_ID='<your-tenant-uuid>'
./scripts/seed_iframe_clients.sh
```

Fixed `client_id` values: `iframe7010`, `iframe7011`, `iframe7012`.

### Option B — dashboard

For each port, create a **public** client with **Embedded iframe login**, **protocol v2**, and **Parent origins**:

- `http://localhost:701x`, `http://127.0.0.1:701x`
- `http://localhost:8080`, `http://127.0.0.1:8080`

Apply policies from the table above.

## 2. Configure demo env

```bash
cd examples/python
cp .env.iframe.701x.example .env.iframe.701x
# Edit TENANT_ID and CLIENT_701x_ID to match your clients
```

## 3. Run containers

```bash
docker compose -f docker-compose.iframe-demos.yml --env-file .env.iframe.701x up --build
```

Open (use `localhost` consistently):

- http://localhost:7010 — login only; Register tab disabled in iframe
- http://localhost:7011 — Register → email with 6-digit code
- http://localhost:7012 — Register → email → enroll TOTP → login with TOTP

## Safari / «cookies blocked in this frame»

Safari (и строгий ITP) часто **не даёт ставить cookie внутри iframe**, даже с прокси `/_auth`. Обход:

1. На странице демо нажмите **Sign in (new tab)** — вход в **отдельной вкладке** (first-party cookies), затем редирект на `/auth/popup-return` и обмен кода на токены.
2. Либо в iframe: **Allow cookies** (нужен жест пользователя на родительской странице) — сработает не всегда.
3. Открывайте только `http://localhost:701x`, не смешивайте с `127.0.0.1`.
4. После обновления Auth Service пересоберите `auth-backend` (cookie `SameSite=None; Secure; Partitioned` на localhost).

## CSRF / `CSRF_INVALID` (Docker)

Demos enable **`DEMO_AUTH_PROXY=1`** (default for 701x): the iframe loads Auth through **`http://localhost:701x/_auth/...`** on the same host/port as the parent page, so `embedded_csrf` cookies are first-party. Without the proxy, loading `http://localhost:8080` inside `http://localhost:7010` is cross-site and browsers often block `SameSite=Lax` cookies → `csrf mismatch`.

Use **`localhost`** consistently (not `127.0.0.1` on one side and `localhost` on the other).

## Troubleshooting

Same as [README_iframe_demo.md](README_iframe_demo.md): parent origins, localhost vs 127.0.0.1.

Server-side API calls use `host.docker.internal:8080`; the **browser** iframe URL is `http://localhost:701x/_auth/embedded-login?...`.

Restart Auth **backend** after changing `CORS__ALLOWED_ORIGINS` in root `.env`.
