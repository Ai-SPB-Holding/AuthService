# Dev portal + iframe demo (port 7013)

End-to-end **local** flow: create an OAuth client in the **developer portal** (`:5175`), export/import JSON config, then run a Python demo app on **:7013** that uses **embedded login** against Auth (`:8080`).

## Prerequisites

1. Auth stack with dev portal:

```bash
cd /path/to/AuthService
make -f Makefile.docker up
# or: docker compose up -d
make -f Makefile.docker migrate
```

2. Services:

| URL | Role |
|-----|------|
| http://localhost:8080 | Auth API |
| http://localhost:5174 | Admin dashboard (create dev portal keys) |
| http://localhost:5175 | Dev portal UI |

3. `.env` includes `AUTH__DEV_PORTAL_ENABLED=true`, `AUTH__DEV_PORTAL_HOST=localhost`, `AUTH__DEV_PORTAL_PUBLIC_BASE_URL=http://localhost:5175`.

## 1. Create a dev portal key (admin)

1. Open http://localhost:5174 and sign in as admin.
2. **Dev keys** → **New dev key** (or create from a client card).
3. Copy the one-time URL, e.g. `http://localhost:5175/dashboard/setup?key=...`.

## 2. Create OAuth client (dev portal)

1. Open the dev key URL in the browser (`localhost`, not `127.0.0.1`).
2. On the gate page, enter **Client ID** (6–12 alphanumeric chars), e.g. `OQCNj4ge`.
3. Complete **Create OAuth client** (redirect URL, scopes, embedded login if needed).

## 3. Import JSON for port 7013

Template: [`config/demo-dev-portal-7013.json`](config/demo-dev-portal-7013.json)

1. Set `"client_id"` in the file to your client (e.g. `OQCNj4ge`).
2. Dev portal → client **edit** page → **Configuration JSON** → **Import JSON** → select the file → **Apply import**.

This sets redirect URIs and parent origins for `http://localhost:7013`.

You can also **Export JSON** after editing in the UI to back up settings.

## 4. Run the :7013 demo

### Option A — full examples stack

```bash
export CLIENT_7013_ID=OQCNj4ge   # your client_id
export JWT_AUDIENCE_7013=OQCNj4ge
make -f Makefile.docker up-examples
```

Open http://localhost:7013

### Option B — demo container only

```bash
cd examples/python
cp .env.iframe.7013.example .env.iframe.7013
# Edit CLIENT_7013_ID and TENANT_ID
docker compose -f ../../deploy/docker/docker-compose.examples.yml up demo-7013 --build
```

### Option C — local Python

```bash
cd examples/python
export CLIENT_7013_ID=OQCNj4ge
export TENANT_ID=00000000-0000-0000-0000-000000000001
export AUTH_PUBLIC_ORIGIN=http://localhost:8080
export AUTH_API_BASE=http://127.0.0.1:8080
export DEMO_AUTH_PROXY=1
python iframe_client_7013_dev_portal.py
```

## 5. Test embedded login

1. Open http://localhost:7013 (use `localhost` consistently).
2. Sign in via iframe or **Sign in (new tab)** if Safari blocks cookies.
3. Auth embedded URL: `http://localhost:8080/embedded-login?client_id=<your_id>`.

## Troubleshooting

| Issue | Fix |
|-------|-----|
| 502 on dev portal API | Restart UI after backend recreate: `docker compose restart dev-portal-ui` |
| Access denied / forbidden | Use `localhost:5175`; check `AUTH__DEV_PORTAL_HOST=localhost` |
| CSRF in iframe | Keep `DEMO_AUTH_PROXY=1`; parent and `/_auth` on same host `:7013` |
| Import rejected | `client_id` in JSON must match the dev portal session client |

See also [README_iframe_demo_701x.md](README_iframe_demo_701x.md) for iframe/CSRF notes.
