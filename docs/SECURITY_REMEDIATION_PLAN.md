# План исправлений AuthService (безопасность и инфраструктура)

Документ составлен по аудиту кода и dev/docker-настройке (декабрь 2025).  
Легенда статусов:

| Статус | Значение |
|--------|----------|
| **DONE** | Уже сделано в репозитории |
| **TODO** | Нужно исправить |
| **PARTIAL** | Частично (есть защита, но с дырой) |

Рекомендуемый порядок работ: **Critical → High → Infra → Medium → Low**.

---

## Уже сделано (инфра / dev)

| Статус | Что |
|--------|-----|
| **DONE** | Docker dev: `backend/Dockerfile.dev`, `deploy/docker/docker-compose.dev.yml`, `Makefile.docker` (пути от `ROOT`, `dev` / `dev-ui`, migrate, hot reload). |
| **DONE** | Compose context: `../../backend`, `../../dashboard-ui`, `../../.env`; `name: authservice` / `authservice-dev`. |
| **DONE** | Пути в `Makefile.users`, `scripts/*`, `test/scripts/*`, README. |
| **DONE** | `.dockerignore` (root, `backend/`, `dashboard-ui/`). |
| **DONE** | `chmod 600` на `.env`, `.env.prod`, `.env.local` (ротация ключей из `.env.prod` — всё ещё **TODO**, см. High). |

---

## Critical

### C1. Делегат клиента может перезаписать секреты всего деплоя

| Поле | Значение |
|------|----------|
| **Статус** | **TODO** |
| **Риск** | Полная компрометация JWT/cookie/TOTP-ключей или DoS (подмена `SERVER__ISSUER`, ключей). |
| **Где** | `backend/src/middleware/settings_access.rs` — `require_settings_access` (стр. 18–51): достаточно роли `admin` **или** любой строки в `client_user_membership`. |
| | `backend/src/http/handlers/admin_settings.rs` — `put_settings` (стр. 75–125): step-up TOTP только если `require_login_2fa` **или** у пользователя уже включён TOTP; при отсутствии 2FA чувствительные поля пишутся без step-up. |
| | `backend/src/services/settings_service.rs` — `apply_settings_update` (стр. 301–398): запись в единый `.env` — `AUTH__JWT_*`, `AUTH__COOKIE_SECRET`, `TOTP__ENCRYPTION_KEY_B64`, `SERVER__ISSUER`. |
| **Маршрут** | `PUT /admin/settings` — слой `require_settings_access` в `backend/src/lib.rs` (~493–502). |
| **Исправление** | 1) Для **любой** записи, затрагивающей deployment-секреты (`would_touch_sensitive`), требовать `is_deployment_global_admin` (`admin_scope::is_deployment_global_admin` / `config.is_global_service_admin`). 2) Убрать запись глобальных ключей в shared `.env` для не-global админов; tenant-настройки — только в БД/tenant-scoped конфиг. 3) **Безусловный** step-up (пароль + TOTP или admin step-up JWT) для sensitive keys, даже если у актора нет личного TOTP. 4) Сузить middleware: `PUT` settings с секретами — только global admin. |
| **Тесты** | Интеграционный: пользователь с `client_user_membership` без global admin → `403` на `PUT` с `private_key_pem`. Global admin без `totp_code` → `400`. |

---

### C2. Кросс-тенантный доступ к `/admin/tenants*`

| Поле | Значение |
|------|----------|
| **Статус** | **TODO** |
| **Риск** | Любой tenant-`admin` видит/создаёт/меняет все тенанты и менеджеров. |
| **Где** | `backend/src/http/handlers/tenant_admin.rs`: |
| | — `list_tenants` (55–87): `SELECT` всех тенантов, нет `is_deployment_global_admin`. |
| | — `create_tenant` (89–169): создание без проверки global. |
| | — `update_tenant` (171–256): `:id` без сравнения с `claims.tenant_id` для non-global. |
| | — `set_tenant_managers` / `list_tenant_managers` (270–331): любой `:tenant_id`. |
| **Маршруты** | `backend/src/lib.rs` 407–417, middleware `require_admin` (достаточно JWT-роли `admin`). |
| **Исправление** | Паттерн как в `assign_user_roles` / `assign_role_permissions` (370–444): если **не** `is_deployment_global_admin`, разрешать только `tenant_id == claims.tenant_id`; `list_tenants` / `create_tenant` — **только** global admin. |
| **Тесты** | Admin tenant A → `PATCH /admin/tenants/{B}` → `403`; global allowlist → `200`. |

---

### C3. Эскалация tenant-manager → `admin`

| Поле | Значение |
|------|----------|
| **Статус** | **TODO** |
| **Риск** | Менеджер тенанта назначает себе роль `admin`. |
| **Где** | `backend/src/http/handlers/tenant_manager.rs` — `list_tenant_manager_roles` (185–201): отдаёт все роли, включая `admin`. |
| | `backend/src/services/tenant_user_admin.rs` — `set_user_roles` / `replace_user_roles_in_tx` (506–569): проверка только `roles.tenant_id`, **нет** фильтра по имени роли. |
| | `backend/src/http/handlers/tenant_admin.rs` — `assign_user_roles` (364–411): тот же `set_user_roles` без запрета `admin`. |
| **Исправление** | Denylist имён (`admin`, возможно кастомные privileged) для акторов `TenantManager` / non-global admin; отдельный путь назначения `admin` только для deployment global admin. В API списка ролей для manager — не отдавать privileged роли. |
| **Тесты** | Manager `PUT .../roles` с `role_id` роли `admin` → `403`. |

---

## High

### H1. `is_active` не проверяется при login / refresh

| Поле | Значение |
|------|----------|
| **Статус** | **TODO** |
| **Где** | `backend/src/services/auth_service.rs` — password login (267–269): только `is_locked`. |
| | `refresh` (537+): после валидации refresh нет `SELECT is_active FROM users`. |
| | `backend/src/repositories/user_repository.rs` (~189–205): поле загружается, но не используется при auth. |
| **Исправление** | После успешного пароля и в начале `refresh`: `if !user.is_active { Forbidden/Unauthorized }`. При `is_active=false` — отзыв семейства refresh (опционально). |
| **Тесты** | Admin выставляет `is_active=false` → login и refresh падают. |

---

### H2. `POST /2fa/setup` сбрасывает 2FA без re-auth

| Поле | Значение |
|------|----------|
| **Статус** | **TODO** |
| **Где** | `backend/src/http/handlers/two_factor.rs` — `setup_2fa` (42–61): только Bearer access. |
| | `backend/src/services/totp_service.rs` — `begin_setup` (55–68): перезапись секрета, `totp_enabled = false`. |
| **Исправление** | Требовать свежий step-up / текущий TOTP / пароль перед `begin_setup`, если TOTP уже включён; иначе запретить повторный setup до disable через `disable()`. |
| **Тесты** | Access token без step-up при включённом TOTP → `403`. |

---

### H3. Обход per-client `mfa_policy` через `/auth/login` без `oauth_client_id`

| Поле | Значение |
|------|----------|
| **Статус** | **TODO** |
| **Где** | `backend/src/services/auth_service.rs` (296–374): блок client MFA только при `client_mfa_enforce && oauth_client_id`. |
| **Исправление** | Связать политику с `audience` / резолвом клиента по `aud` + tenant; или отклонять login без `oauth_client_id`, когда `OIDC__CLIENT_MFA_ENFORCE=true`. Документировать контракт API. |
| **Тесты** | Client `mfa_policy=required`, login с `aud` клиента но без `oauth_client_id` → MFA required. |

---

### H4. Повторное использование TOTP в окне ±1 шаг (~90 с)

| Поле | Значение |
|------|----------|
| **Статус** | **TODO** |
| **Где** | `backend/src/security/totp_impl.rs` — `TOTP_SKEW = 1`, `check_totp` без replay. |
| | `backend/src/services/totp_service.rs` — `verify_login_totp`, `complete_setup`, `disable` (177–218). |
| **Исправление** | После успешной проверки сохранять последний использованный time-step (Redis или `users.totp_last_step`) и отклонять тот же step; учитывать client-TOTP в `client_user_mfa`. |
| **Тесты** | Два запроса с одним кодом в одном 30s окне → второй `401`. |

---

### H5. `/introspect` и `/revoke` не привязаны к владельцу токена

| Поле | Значение |
|------|----------|
| **Статус** | **TODO** |
| **Где** | `backend/src/http/handlers/oidc.rs` — `revoke` (497–525), `introspect` (527–571). |
| | `backend/src/services/auth_service.rs` — `verify_oauth_client_introspect_or_revoke` (~765+); `logout` по произвольному токену. |
| **Исправление** | Хранить `oauth_client_row_id` / `client_id` на access (или lookup по `jti`/`sid`); introspect/revoke только если authenticated client совпадает с issuer токена **или** confidential admin client с явным scope. Не интроспектировать `admin_api_audience` для чужих public clients. |
| **Тесты** | Client A introspects token, выданный для client B → `active: false` или `403`. |

---

### H6. Секреты `.env.prod` — права исправлены, ротация не сделана

| Поле | Значение |
|------|----------|
| **Статус** | **TODO** (операционно) |
| **Где** | Локальный/серверный `.env.prod` (не в git). |
| **Исправление** | Ротировать RSA, `AUTH__COOKIE_SECRET`, `TOTP__ENCRYPTION_KEY_B64`, bootstrap token; checklist в `docs/SECRETS_AND_KEYS.md`. |

---

### H7. Postgres/Redis опубликованы с тривиальными кредами

| Поле | Значение |
|------|----------|
| **Статус** | **TODO** (prod/publish compose) |
| **Где** | `deploy/docker/docker-compose.yml` (postgres 74–75, redis 88–89). |
| | `deploy/docker/docker-compose.publish.yml` (проверить аналогично). |
| **Исправление** | Убрать `ports` на `0.0.0.0` для prod; только internal network; сильные пароли + Redis `requirepass`; dev-compose можно оставить с документированным риском. |

---

### H8. Миграция 0016 и процесс миграций

| Поле | Значение |
|------|----------|
| **Статус** | **TODO** |
| **Где** | `backend/migrations/0016_fks_client_row_sessions.sql` — безусловные `DELETE` (стр. 12, 31, 71, 88). |
| | `Makefile.docker` `dev-migrate` — последовательный `psql` без единой таблицы версий / транзакции на файл. |
| | `scripts/deploy-update.sh` (если применяет миграции так же). |
| **Исправление** | Ввести `schema_migrations` (номер, checksum, applied_at); каждый файл в `BEGIN…COMMIT`; для 0016 на существующих prod — dry-run/backup; новые деструктивные шаги — только с явным флагом или отдельной repair-миграцией. |

---

### H9. Глобальная уникальность `clients.client_id` снята — неоднозначный lookup

| Поле | Значение |
|------|----------|
| **Статус** | **TODO** |
| **Где** | `backend/migrations/0015_true_multitenant_email_norm.sql` — `DROP INDEX uq_clients_client_id`. |
| | `backend/src/http/handlers/oidc_login.rs` (~96–99): `WHERE client_id = $1 LIMIT 1`. |
| | `backend/src/services/client_oauth.rs` — `fetch_client_rows_by_public_id` (193–202): несколько строк; `pick_client_row_authenticated` частично ловит public duplicate. |
| **Исправление** | Pre-login/authorize всегда с `tenant_id` или unique `(tenant_id, client_id)`; убрать `LIMIT 1` без tenant; embedded_login уже с tenant — выровнять oidc_login. |
| **Тесты** | Два тенанта, один `client_id` — authorize с tenant hint выбирает правильного. |

---

## Medium

### M1. Admin JWT не отзывается server-side

| **Статус** | **TODO** |
| **Где** | `backend/src/middleware/admin.rs` — `require_admin`: только `jwt.verify`, без `sid`/denylist как у user API. |
| **Исправление** | Привязка admin access к refresh/session row или короткий TTL + rotation; опционально denylist по `jti` при logout. |

### M2. Admin step-up token многоразовый

| **Статус** | **TODO** |
| **Где** | `backend/src/middleware/admin.rs` (27–36): `verify_mfa_stepup` без `consume_mfa_stepup_once` (`auth_service.rs` 130–149 — consume только для login MFA). |
| **Исправление** | Одноразовое потребление step-up для mutating admin или отдельный короткий admin step-up с Redis binding. |

### M3. Cookie `idp_session`

| **Статус** | **TODO** |
| **Где** | `backend/src/http/handlers/two_factor.rs` (~88–92): `Max-Age=3600`, без `Secure` в шаблоне Set-Cookie. |
| | `backend/src/http/handlers/oidc_login.rs` — logout clear cookie. |
| **Исправление** | `Secure` при HTTPS, TTL из config, отзыв при password change / global logout (version в claims + blocklist). |

### M4. `X-Forwarded-For` — левый хоп

| **Статус** | **TODO** |
| **Где** | `backend/src/middleware/client_ip.rs` (22–35): первый валидный IP в цепочке. |
| **Исправление** | Брать **правый** доверенный hop (`last` перед peer) или только `X-Real-IP` от nginx; документировать `ACCESS_LOG__TRUSTED_PROXY_*`. |

### M5. Нет rate-limit на чувствительных auth-эндпоинтах

| **Статус** | **TODO** |
| **Где** | `backend/src/middleware/rate_limit.rs` — только `/token`, `/authorize`, `/api/login`. |
| | Нет лимитов: `/auth/password-reset/request`, `/auth/refresh`, `/auth/login/mfa`, `/auth/register`, `/api/register*`, `/api/session-code`. |
| | `user_invitations::verify_invite_email_code` (650–689) — брутфорс 6 цифр без счётчика попыток. |
| **Исправление** | Redis per-IP + per-email/token; lockout после N попыток на invite code. |

### M6. Password reset неполный

| **Статус** | **TODO** |
| **Где** | `backend/src/http/handlers/auth.rs` (449–468): `let _ = request_password_reset` — токен не отправляется по email. |
| | `confirm_password_reset` (2014–2017): минимум 8 символов, не `PasswordPolicy`. |
| **Исправление** | Подключить mailer; единая валидация пароля; rate-limit на request/confirm. |

### M7. Timing-oracle существования аккаунта на логине

| **Статус** | **TODO** |
| **Где** | `backend/src/services/auth_service.rs` — при отсутствии user нет Argon2 verify. |
| **Исправление** | Dummy hash verify на фиктивном хеше + постоянное время ответа. |

### M8. nginx: `add_header` затирает наследуемые заголовки

| **Статус** | **TODO** |
| **Где** | `deploy/nginx/authservice-prod.conf` (273–303): `location /assets/`, `location /`. |
| **Исправление** | `add_header ... always;` и дублировать HSTS/CSP в каждом location или вынести в server-level. |

### M9. Индексы и FK

| **Статус** | **TODO** |
| **Где** | Нет индекса на `refresh_tokens.token_hash` (отзыв/logout по хэшу). |
| | Нет FK на `audit_log.tenant_id`, часть tenant-scoped таблиц. |
| **Исправление** | Миграция `CREATE INDEX CONCURRENTLY` + FK с осторожным backfill. |

### M10. Bootstrap / local-admin и строка `tenants`

| **Статус** | **TODO** |
| **Где** | `backend/src/http/handlers/bootstrap.rs` — создание user без гарантии `tenants` row. |
| **Исправление** | `INSERT INTO tenants` при bootstrap; то же для local-admin скриптов. |

### M11. Docker / supply chain

| **Статус** | **TODO** |
| **Где** | `backend/Dockerfile` — образ `root`, теги `postgres:16`, `redis:7` без digest. |
| **Исправление** | `USER` non-root, pin digest; `cargo audit` в CI. |

### M12. Dev portal token в `localStorage`

| **Статус** | **TODO** |
| **Где** | `dashboard-ui/src/features/dev-portal/dev-portal-session-store.ts` — `auth_dev_portal_token`. |
| **Исправление** | HttpOnly session cookie или BFF; минимальный scope + короткий TTL. |

---

## Low / гигиена

| ID | Статус | Где | Действие |
|----|--------|-----|----------|
| L1 | TODO | `backend/src/http/handlers/metrics.rs` (15–21) | `/metrics` открыт без `METRICS__BYPASS_TOKEN`; сравнение токена не constant-time → `subtle::ConstantTimeEq`. |
| L2 | TODO | `backend/src/http/handlers/bootstrap.rs` (47) | Bootstrap token `!=` → constant-time. |
| L3 | TODO | `admin_security.rs`, `ip_access_admin.rs` (~76, 207) | `(page - 1) * limit` — проверка overflow / cap `page*limit`. |
| L4 | TODO | PKCE verify в `client_oauth` | Constant-time сравнение challenge. |
| L5 | TODO | Clippy / deps | `tower`, `validator` unused; collapsible_if в CI (`-D warnings`). |
| L6 | TODO | `.env.example` | Не задавать реальный UUID global admin по умолчанию. |
| L7 | TODO | `.github/workflows/authservice.yml` | Только `backend/**`; добавить `npm ci`, `npm audit`, `docker compose config`, опционально frontend build. |
| L8 | TODO | `dashboard-ui` | `npm audit --omit=dev`: axios, react-router, zod — обновить зависимости. |

---

## Карта маршрутов и middleware (для навигации)

```text
PUT  /admin/settings     → settings_access (admin OR client_user_membership)  [C1]
GET  /admin/tenants…     → require_admin (role admin only)                   [C2]
PUT  /admin/users/:id/roles → require_admin + tenant_admin::assign_user_roles [C3]
POST /2fa/setup          → require_bearer_user                                 [H2]
POST /auth/login         → auth_service::login                                [H1,H3]
POST /token …/revoke     → oidc::revoke / introspect                          [H5]
```

Эталон проверки global admin: `backend/src/http/handlers/admin_scope.rs` — `is_deployment_global_admin`.

---

## Предлагаемые коммиты / PR

1. **security/critical** — C1–C3 + тесты в `backend/tests/`.
2. **security/auth-high** — H1–H5.
3. **infra/migrations** — H8, H7, M9.
4. **hardening-medium** — M4–M8, rate limits M5.
5. **ci-deps** — L5–L8.

---

## Чеклист после исправлений

- [ ] `cargo test --all-features` (backend)
- [ ] `cargo clippy -- -D warnings` на toolchain CI
- [ ] Ручной прогон: tenant admin не видит чужие tenants
- [ ] Ручной прогон: manager не может выдать `admin`
- [ ] `make -f Makefile.docker dev-migrate` на чистой БД
- [ ] `npm audit` / `cargo audit` в CI зелёные или с waivers
- [ ] Ротация prod-секретов задокументирована в журнале деплоя

---

*Файл обновлять по мере закрытия пунктов: менять **TODO** → **DONE** и добавлять ссылку на PR/commit.*