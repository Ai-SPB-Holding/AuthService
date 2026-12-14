# Auth Service + Python iframe demos (Docker)

Поднимает **AuthService** (backend, dashboard, dev portal, Postgres, Redis) и **6 Python-демо** с разными сценариями авторизации.

| URL | Сценарий |
|-----|----------|
| http://localhost:8080 | Auth API + embedded login |
| http://localhost:5174 | Admin dashboard |
| http://localhost:7010 | Login only (`allow_user_registration=false`) |
| http://localhost:7011 | Register + email verification |
| http://localhost:7012 | Register + email + client TOTP (MFA required) |
| http://localhost:5175 | Dev portal UI (OAuth client config + JSON import/export) |
| http://localhost:7013 | Dev portal OAuth client demo ([README_dev_portal_7013.md](README_dev_portal_7013.md)) |
| http://localhost:9898 | Public OAuth client (iframe) |
| http://localhost:9999 | Confidential client (iframe + refresh token) |

## Быстрый старт

Из корня репозитория AuthService:

```bash
# 1. Убедитесь, что есть .env (скопируйте из .env.example при необходимости)
#    В .env должен быть AUTH__BOOTSTRAP_ADMIN_TOKEN (для seed-examples)

# 2. Сборка и запуск
make -f Makefile.docker up-examples

# 3. Миграции БД
make -f Makefile.docker migrate

# 4. Создать admin + OAuth clients для демо
make -f Makefile.docker seed-examples
```

После `seed-examples` admin для dashboard:

- **Email:** `admin@docker.local`
- **Password:** `AdminDocker123!`
- **Tenant:** `00000000-0000-0000-0000-000000000001`

OAuth client ids: `iframe7010`, `iframe7011`, `iframe7012`, `iframe9898`, `iframe9999`.

Secret для confidential `iframe9999`: `dev-docker-confidential-secret-9999`

## Команды

```bash
make -f Makefile.docker up-examples      # старт всего стека
make -f Makefile.docker down-examples    # остановка
make -f Makefile.docker logs-demos       # логи Python-демо
make -f Makefile.docker seed-examples    # повторный import (дубликаты client_id → skip)
```

## Файлы

| Файл | Назначение |
|------|------------|
| [`deploy/docker/docker-compose.yml`](../../deploy/docker/docker-compose.yml) | Auth stack (backend, dashboard, postgres, redis) |
| [`deploy/docker/docker-compose.examples.yml`](../../deploy/docker/docker-compose.examples.yml) | Overlay: CORS + 6 demo-сервисов |
| [`deploy/docker/docker-compose.dev.yml`](../../deploy/docker/docker-compose.dev.yml) | Dev-стек: backend с hot reload (`make -f Makefile.docker dev`) |
| [`examples/python/.env.docker`](.env.docker) | Env для demo-контейнеров |
| [`examples/python/config/demo-oauth-clients.json`](config/demo-oauth-clients.json) | JSON import всех demo clients |
| [`examples/python/scripts/docker-seed-demo-stack.sh`](scripts/docker-seed-demo-stack.sh) | Bootstrap + import |

## Важно для браузера

- Открывайте демо только через **`http://localhost:PORT`**, не смешивайте с `127.0.0.1`.
- Iframe использует `/_auth` proxy на том же порту (CSRF cookies first-party).
- Для регистрации на 7011/7012 нужен `EMAIL__API_KEY_SECRET` в `.env` Auth Service.

## Только Python-демо (Auth уже запущен на хосте)

```bash
cd examples/python
docker compose -f docker-compose.iframe-demos.yml up --build
```

(legacy compose; использует `host.docker.internal:8080`)

## Только Auth без демо

```bash
make -f Makefile.docker up
make -f Makefile.docker migrate
```
