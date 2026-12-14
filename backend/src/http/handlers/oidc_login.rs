//! Browser login page for unauthenticated `GET /oauth2/authorize` (`OIDC__LOGIN_URL`).

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use serde::Deserialize;
use serde_json::Value;
use sqlx::Row;
use uuid::Uuid;

use super::embedded_i18n::{
    all_messages, locale_labels, messages_for_locale, resolve_embedded_locale, LOCALES,
};
use crate::services::app_state::AppState;
use crate::services::errors::AppError;

#[derive(Debug, Deserialize)]
pub struct OidcLoginQuery {
    pub return_to: Option<String>,
    pub lang: Option<String>,
}

fn parse_site_origin(raw: &str) -> Option<String> {
    let u = url::Url::parse(raw.trim()).ok()?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return None;
    }
    let host = u.host_str()?;
    let port = u.port();
    let origin = match port {
        Some(p) => format!("{}://{}:{}", u.scheme(), host, p),
        None => format!("{}://{}", u.scheme(), host),
    };
    Some(origin)
}

fn origin_matches_issuer(site: &str, issuer: &str) -> bool {
    let Some(iss) = parse_site_origin(issuer.trim()) else {
        return false;
    };
    site.trim_end_matches('/') == iss.trim_end_matches('/')
}

/// `return_to` must point at this IdP's authorize endpoint (same issuer origin).
fn validate_oidc_return_to(raw: Option<&str>, issuer: &str) -> Option<String> {
    let raw = raw.map(str::trim).filter(|s| !s.is_empty())?;
    let u = url::Url::parse(raw).ok()?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return None;
    }
    if !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    let origin = parse_site_origin(raw)?;
    if !origin_matches_issuer(&origin, issuer) {
        return None;
    }
    let path = u.path();
    if path != "/oauth2/authorize" && path != "/authorize" {
        return None;
    }
    if u
        .query_pairs()
        .find(|(k, _)| k == "response_type")
        .map(|(_, v)| v.as_ref() != "code")
        .unwrap_or(true)
    {
        return None;
    }
    let mut out = u;
    out.set_fragment(None);
    Some(out.into())
}

struct LoginContext {
    tenant_id: Uuid,
    oauth_client_id: String,
    audience: String,
    theme: Option<Value>,
}

async fn resolve_login_context(state: &AppState, return_to: &str) -> Result<LoginContext, AppError> {
    let u = url::Url::parse(return_to).map_err(|_| {
        AppError::Validation("invalid return_to URL".to_string())
    })?;
    let client_id = u
        .query_pairs()
        .find(|(k, _)| k == "client_id")
        .map(|(_, v)| v.to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::Validation("return_to missing client_id".to_string()))?;

    let row = sqlx::query(
        "SELECT tenant_id::text AS tenant_id,
                COALESCE(embedded_token_audience, client_id::text) AS audience,
                embedded_ui_theme
         FROM clients WHERE client_id = $1 LIMIT 1",
    )
    .bind(&client_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::Validation("unknown client_id in return_to".to_string()))?;

    let tenant_id: String = row
        .try_get("tenant_id")
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let audience: String = row
        .try_get("audience")
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let theme: Option<Value> = row.try_get("embedded_ui_theme").ok().flatten();
    let tenant_uuid =
        Uuid::parse_str(&tenant_id).map_err(|_| AppError::Internal("bad tenant_id".into()))?;
    Ok(LoginContext {
        tenant_id: tenant_uuid,
        oauth_client_id: client_id,
        audience,
        theme,
    })
}

fn locale_options_html(current: &str, labels: &Value) -> String {
    let mut out = String::new();
    for loc in LOCALES {
        let label = labels
            .get(*loc)
            .and_then(|v| v.as_str())
            .unwrap_or(*loc);
        let selected = if *loc == current { " selected" } else { "" };
        out.push_str(&format!(
            r#"<option value="{loc}"{selected}>{label}</option>"#
        ));
    }
    out
}

pub async fn oidc_login_page(
    State(state): State<Arc<AppState>>,
    Query(q): Query<OidcLoginQuery>,
) -> Result<Response, AppError> {
    let issuer = state.config.server.issuer.trim();
    let return_to = validate_oidc_return_to(q.return_to.as_deref(), issuer);
    let ctx = if let Some(ref rt) = return_to {
        Some(resolve_login_context(&state, rt).await?)
    } else {
        None
    };

    let theme = ctx.as_ref().and_then(|c| c.theme.as_ref());
    let (locale, show_locale_switcher, dir) = resolve_embedded_locale(
        q.lang.as_deref(),
        theme,
        &state.config.auth.embedded_default_locale,
        state.config.auth.embedded_show_locale_switcher,
    );
    let msgs = messages_for_locale(&locale);
    let all_msgs = all_messages();
    let labels = locale_labels();
    let t = |key: &str| -> String {
        msgs.get(key)
            .and_then(|v| v.as_str())
            .unwrap_or(key)
            .to_string()
    };

    let return_to_json = serde_json::to_string(return_to.as_deref().unwrap_or(""))
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let audience_json = serde_json::to_string(ctx.as_ref().map(|c| c.audience.as_str()).unwrap_or(""))
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let oauth_client_id_json =
        serde_json::to_string(ctx.as_ref().map(|c| c.oauth_client_id.as_str()).unwrap_or(""))
            .map_err(|e| AppError::Internal(e.to_string()))?;
    let tenant_id_json = serde_json::to_string(
        &ctx.as_ref()
            .map(|c| c.tenant_id.to_string())
            .unwrap_or_default(),
    )
    .map_err(|e| AppError::Internal(e.to_string()))?;
    let locale_json =
        serde_json::to_string(&locale).map_err(|e| AppError::Internal(e.to_string()))?;
    let messages_json =
        serde_json::to_string(&all_msgs).map_err(|e| AppError::Internal(e.to_string()))?;
    let show_switcher_json = if show_locale_switcher { "true" } else { "false" };
    let locale_select = if show_locale_switcher {
        format!(
            r#"<div class="lang-row"><label for="langSelect" data-i18n="language">{lang}</label><select id="langSelect">{opts}</select></div>"#,
            lang = t("language"),
            opts = locale_options_html(&locale, &labels),
        )
    } else {
        String::new()
    };

    let html = format!(
        r##"<!DOCTYPE html>
<html lang="{locale}" dir="{dir}">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title data-i18n="pageTitle">{page_title}</title>
  <style>
    :root {{
      color-scheme: light dark;
      --primary: #4f46e5;
      --primary-hover: #4338ca;
      --primary-soft: #eef2ff;
      --bg-top: #eef2ff;
      --bg-bottom: #f8fafc;
      --surface: #ffffff;
      --surface-border: #e2e8f0;
      --title: #1e293b;
      --text: #334155;
      --text-muted: #64748b;
      --label: #475569;
      --input-bg: #ffffff;
      --input-border: #cbd5e1;
      --input-focus: rgb(79 70 229 / 0.18);
      --btn-text: #ffffff;
      --err-bg: #fef2f2;
      --err-border: #fecaca;
      --err-text: #b91c1c;
      --mfa-bg: #eff6ff;
      --mfa-border: #bfdbfe;
      --mfa-title: #1e3a8a;
      --radius: 16px;
      --shadow: 0 4px 6px -1px rgb(15 23 42 / 0.06), 0 20px 40px -12px rgb(79 70 229 / 0.14);
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Arial, sans-serif;
    }}
    @media (prefers-color-scheme: dark) {{
      :root {{
        --primary: #818cf8;
        --primary-hover: #a5b4fc;
        --primary-soft: rgb(79 70 229 / 0.18);
        --bg-top: #0f172a;
        --bg-bottom: #020617;
        --surface: #1e293b;
        --surface-border: #334155;
        --title: #f8fafc;
        --text: #e2e8f0;
        --text-muted: #94a3b8;
        --label: #cbd5e1;
        --input-bg: #0f172a;
        --input-border: #475569;
        --input-focus: rgb(129 140 248 / 0.22);
        --btn-text: #0f172a;
        --err-bg: rgb(127 29 29 / 0.22);
        --err-border: rgb(248 113 113 / 0.35);
        --err-text: #fecaca;
        --mfa-bg: rgb(30 58 138 / 0.22);
        --mfa-border: rgb(96 165 250 / 0.28);
        --mfa-title: #bfdbfe;
        --shadow: 0 4px 6px -1px rgb(0 0 0 / 0.28), 0 24px 48px -12px rgb(0 0 0 / 0.45);
      }}
    }}
    *, *::before, *::after {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 32px 16px;
      background: linear-gradient(165deg, var(--bg-top) 0%, var(--bg-bottom) 55%);
      color: var(--text);
      -webkit-font-smoothing: antialiased;
    }}
    .card {{
      width: min(448px, 100%);
      padding: 32px 28px 28px;
      border-radius: var(--radius);
      background: var(--surface);
      border: 1px solid var(--surface-border);
      box-shadow: var(--shadow);
    }}
    .lang-row {{
      display: flex;
      align-items: center;
      justify-content: flex-end;
      gap: 8px;
      margin-bottom: 12px;
    }}
    .lang-row label {{ margin: 0; font-size: 0.75rem; font-weight: 500; color: var(--text-muted); }}
    .lang-row select {{
      padding: 6px 10px;
      border-radius: 8px;
      border: 1px solid var(--input-border);
      background: var(--input-bg);
      color: var(--text);
      font-size: 0.8125rem;
    }}
    .brand {{ text-align: center; margin-bottom: 28px; }}
    .brand-icon {{
      width: 52px; height: 52px; margin: 0 auto 14px; border-radius: 14px;
      display: grid; place-items: center; background: var(--primary-soft); color: var(--primary);
    }}
    .brand-icon svg {{ width: 26px; height: 26px; }}
    .brand-text h1 {{
      margin: 0 0 6px; font-size: 1.5rem; font-weight: 700; letter-spacing: -0.03em; color: var(--title);
    }}
    .brand-text p {{ margin: 0; color: var(--text-muted); font-size: 0.9375rem; line-height: 1.5; }}
    .err {{
      display: none; margin-bottom: 18px; padding: 11px 13px; border-radius: 10px;
      border: 1px solid var(--err-border); background: var(--err-bg); color: var(--err-text);
      font-size: 0.875rem; line-height: 1.45;
    }}
    .err:not(:empty) {{ display: block; }}
    .field {{ margin-bottom: 16px; }}
    label {{ display: block; font-size: 0.8125rem; font-weight: 600; margin-bottom: 7px; color: var(--label); }}
    input {{
      width: 100%; padding: 11px 13px; border: 1px solid var(--input-border); border-radius: 10px;
      font-size: 0.9375rem; background: var(--input-bg); color: var(--text);
      transition: border-color 0.15s ease, box-shadow 0.15s ease;
    }}
    input:focus {{ outline: none; border-color: var(--primary); box-shadow: 0 0 0 3px var(--input-focus); }}
    .btn-row {{ display: flex; gap: 10px; margin-top: 8px; }}
    button {{
      width: 100%; padding: 12px 16px; border: 0; border-radius: 10px;
      font-size: 0.9375rem; font-weight: 600; cursor: pointer;
    }}
    button.primary {{
      background: var(--primary); color: var(--btn-text);
      box-shadow: 0 1px 2px rgb(15 23 42 / 0.08), 0 8px 20px -6px rgb(79 70 229 / 0.45);
    }}
    button.primary:hover:not(:disabled) {{ background: var(--primary-hover); }}
    button:disabled {{ opacity: 0.6; cursor: wait; }}
    button.secondary {{
      background: transparent; color: var(--text); border: 1px solid var(--input-border); font-weight: 500;
    }}
    .mfa-panel, .enroll-panel {{
      padding: 18px; border-radius: 12px; border: 1px solid var(--mfa-border); background: var(--mfa-bg);
    }}
    .mfa-panel h2, .enroll-panel h2 {{
      margin: 0 0 6px; font-size: 0.9375rem; font-weight: 600; color: var(--mfa-title);
    }}
    .mfa-panel p, .enroll-panel p {{
      margin: 0 0 14px; font-size: 0.8125rem; color: var(--text-muted); line-height: 1.5;
    }}
    .enroll-qr {{
      display: none; width: 180px; height: 180px; margin: 0 auto 12px; background: #fff; border-radius: 8px;
    }}
    .enroll-secret {{
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.75rem;
      word-break: break-all; text-align: center; margin: 0 0 14px; color: var(--text);
    }}
    .enroll-link {{ display: block; text-align: center; margin-bottom: 14px; font-size: 0.8125rem; }}
    .hidden {{ display: none !important; }}
    .footer-note {{
      margin-top: 22px; padding-top: 18px; border-top: 1px solid var(--surface-border);
      font-size: 0.75rem; color: var(--text-muted); text-align: center; line-height: 1.5;
    }}
  </style>
</head>
<body>
  <div class="card">
    {locale_select}
    <div class="brand">
      <div class="brand-icon" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          <path d="M9 12l2 2 4-4"/>
        </svg>
      </div>
      <div class="brand-text">
        <h1 data-i18n="signIn">{sign_in}</h1>
        <p id="lead" data-i18n="corporateAuth">{corporate}</p>
      </div>
    </div>
    <div id="err" class="err" role="alert"></div>
    <form id="loginForm">
      <div class="field">
        <label for="email" data-i18n="email">{email}</label>
        <input id="email" name="email" type="email" autocomplete="username" required />
      </div>
      <div class="field">
        <label for="password" data-i18n="password">{password}</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required />
      </div>
      <button type="submit" id="submitBtn" class="primary" data-i18n="signIn">{sign_in}</button>
    </form>
    <form id="mfaForm" class="hidden">
      <div class="mfa-panel">
        <h2 data-i18n="mfaTitle">{mfa_title}</h2>
        <p data-i18n="mfaHint">{mfa_hint}</p>
        <div class="field">
          <label for="totp" data-i18n="code">{code}</label>
          <input id="totp" name="totp" inputmode="numeric" autocomplete="one-time-code" maxlength="8" required />
        </div>
        <div class="btn-row">
          <button type="submit" id="mfaBtn" class="primary" data-i18n="verify">{verify}</button>
          <button type="button" id="mfaBackBtn" class="secondary" data-i18n="back">{back}</button>
        </div>
      </div>
    </form>
    <form id="enrollForm" class="hidden">
      <div class="enroll-panel">
        <h2 data-i18n="totpRegTitle">{enroll_title}</h2>
        <p id="enrollHint" data-i18n="enrollLead">{enroll_lead}</p>
        <img id="enrollQr" class="enroll-qr" alt="QR" />
        <a id="enrollLink" class="enroll-link hidden" href="#" target="_blank" rel="noopener" data-i18n="openAuthenticator">{open_auth}</a>
        <p id="enrollSecret" class="enroll-secret"></p>
        <div class="field">
          <label for="enrollTotp" data-i18n="authenticatorCode">{auth_code}</label>
          <input id="enrollTotp" name="enrollTotp" inputmode="numeric" autocomplete="one-time-code" maxlength="8" required />
        </div>
        <div class="btn-row">
          <button type="submit" id="enrollBtn" class="primary" data-i18n="verify">{verify}</button>
          <button type="button" id="enrollBackBtn" class="secondary" data-i18n="back">{back}</button>
        </div>
      </div>
    </form>
    <p class="footer-note" data-i18n="footerNote">{footer}</p>
  </div>
  <script>
  (function() {{
    var CFG = {{
      return_to: {return_to_json},
      tenant_id: {tenant_id_json},
      audience: {audience_json},
      oauth_client_id: {oauth_client_id_json},
      locale: {locale_json},
      show_locale_switcher: {show_switcher_json},
      messages: {messages_json}
    }};
    function t(key) {{
      var pack = (CFG.messages && CFG.messages[CFG.locale]) || {{}};
      return pack[key] || key;
    }}
    function applyI18n() {{
      document.documentElement.lang = CFG.locale;
      document.documentElement.dir = (CFG.locale === 'ar') ? 'rtl' : 'ltr';
      document.querySelectorAll('[data-i18n]').forEach(function(el) {{
        var key = el.getAttribute('data-i18n');
        if (key) el.textContent = t(key);
      }});
      var titleEl = document.querySelector('title');
      if (titleEl) titleEl.textContent = t('pageTitle');
      if (currentView === 'login') leadEl.textContent = t('corporateAuth');
      else if (currentView === 'mfa') leadEl.textContent = t('mfaLead');
      else if (currentView === 'enroll') leadEl.textContent = t('enrollLead');
    }}
    var errEl = document.getElementById('err');
    var loginForm = document.getElementById('loginForm');
    var mfaForm = document.getElementById('mfaForm');
    var enrollForm = document.getElementById('enrollForm');
    var submitBtn = document.getElementById('submitBtn');
    var mfaBtn = document.getElementById('mfaBtn');
    var mfaBackBtn = document.getElementById('mfaBackBtn');
    var enrollBtn = document.getElementById('enrollBtn');
    var enrollBackBtn = document.getElementById('enrollBackBtn');
    var leadEl = document.getElementById('lead');
    var stepUpToken = null;
    var enrollToken = null;
    var currentView = 'login';

    function showErr(msg) {{ errEl.textContent = msg || ''; }}
    function showLogin() {{
      currentView = 'login';
      mfaForm.classList.add('hidden');
      enrollForm.classList.add('hidden');
      loginForm.classList.remove('hidden');
      leadEl.textContent = t('corporateAuth');
      stepUpToken = null;
      enrollToken = null;
      document.getElementById('totp').value = '';
      document.getElementById('enrollTotp').value = '';
    }}
    function showMfa() {{
      currentView = 'mfa';
      loginForm.classList.add('hidden');
      enrollForm.classList.add('hidden');
      mfaForm.classList.remove('hidden');
      leadEl.textContent = t('mfaLead');
      document.getElementById('totp').focus();
    }}
    function showEnroll() {{
      currentView = 'enroll';
      loginForm.classList.add('hidden');
      mfaForm.classList.add('hidden');
      enrollForm.classList.remove('hidden');
      leadEl.textContent = t('enrollLead');
    }}
    function finishRedirect() {{
      if (!CFG.return_to) {{
        showErr(t('signedInClose'));
        return;
      }}
      window.location.replace(CFG.return_to);
    }}
    async function postJson(url, body, headers) {{
      var h = {{ 'Content-Type': 'application/json' }};
      if (headers) Object.assign(h, headers);
      var res = await fetch(url, {{
        method: 'POST',
        credentials: 'include',
        headers: h,
        body: JSON.stringify(body)
      }});
      var data = await res.json().catch(function() {{ return {{}}; }});
      return {{ ok: res.ok, status: res.status, data: data }};
    }}
    async function loadEnrollSetup(token) {{
      var r = await postJson('/auth/client-totp-enroll/setup', {{}}, {{
        'Authorization': 'Bearer ' + token
      }});
      // setup endpoint ignores body; retry with empty POST that some proxies require
      if (!r.ok || !r.data.otpauth_url) {{
        var res = await fetch('/auth/client-totp-enroll/setup', {{
          method: 'POST',
          credentials: 'include',
          headers: {{ 'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json' }},
          body: '{{}}'
        }});
        r = {{ ok: res.ok, status: res.status, data: await res.json().catch(function() {{ return {{}}; }}) }};
      }}
      var d = r.data || {{}};
      if (!r.ok || !d.otpauth_url) {{
        showErr(d.error || d.message || t('unexpectedResponse'));
        return false;
      }}
      var qr = document.getElementById('enrollQr');
      if (d.qr_svg_base64) {{
        qr.src = 'data:image/svg+xml;base64,' + d.qr_svg_base64;
        qr.style.display = 'block';
      }}
      var link = document.getElementById('enrollLink');
      link.href = d.otpauth_url;
      link.classList.remove('hidden');
      var secret = document.getElementById('enrollSecret');
      secret.textContent = d.secret_base32 ? (t('secretLabel') + ': ' + d.secret_base32) : '';
      return true;
    }}
    async function startClientEnroll(token) {{
      enrollToken = token;
      showEnroll();
      showErr('');
      enrollBtn.disabled = true;
      try {{
        await loadEnrollSetup(token);
      }} finally {{
        enrollBtn.disabled = false;
      }}
    }}
    async function startGlobalEnroll(token) {{
      enrollToken = token;
      showEnroll();
      showErr('');
      enrollBtn.disabled = true;
      try {{
        var res = await fetch('/2fa/setup', {{
          method: 'POST',
          credentials: 'include',
          headers: {{ 'Authorization': 'Bearer ' + token }}
        }});
        var d = await res.json().catch(function() {{ return {{}}; }});
        if (!res.ok || !d.otpauth_url) {{
          showErr(d.error || d.message || t('unexpectedResponse'));
          return;
        }}
        var qr = document.getElementById('enrollQr');
        if (d.qr_svg_base64) {{
          qr.src = 'data:image/svg+xml;base64,' + d.qr_svg_base64;
          qr.style.display = 'block';
        }}
        var link = document.getElementById('enrollLink');
        link.href = d.otpauth_url;
        link.classList.remove('hidden');
        document.getElementById('enrollSecret').textContent =
          d.secret_base32 ? (t('secretLabel') + ': ' + d.secret_base32) : '';
        enrollForm.dataset.mode = 'global';
      }} finally {{
        enrollBtn.disabled = false;
      }}
    }}

    var langSelect = document.getElementById('langSelect');
    if (langSelect && CFG.show_locale_switcher) {{
      langSelect.addEventListener('change', function() {{
        var next = langSelect.value;
        var u = new URL(window.location.href);
        u.searchParams.set('lang', next);
        window.location.replace(u.toString());
      }});
    }}

    loginForm.addEventListener('submit', async function(ev) {{
      ev.preventDefault();
      showErr('');
      if (!CFG.return_to) {{
        showErr(t('missingReturnTo'));
        return;
      }}
      submitBtn.disabled = true;
      submitBtn.textContent = t('signingIn');
      try {{
        var email = document.getElementById('email').value.trim();
        var password = document.getElementById('password').value;
        var r = await postJson('/auth/login', {{
          tenant_id: CFG.tenant_id,
          email: email,
          password: password,
          audience: CFG.audience,
          oauth_client_id: CFG.oauth_client_id || undefined,
          set_idp_session: true
        }});
        var d = r.data || {{}};
        if (d.mfa_required && d.step_up_token) {{
          stepUpToken = d.step_up_token;
          showMfa();
          return;
        }}
        if (d.client_totp_enrollment_required && d.enrollment_token) {{
          enrollForm.dataset.mode = 'client';
          await startClientEnroll(d.enrollment_token);
          return;
        }}
        if (d.totp_enrollment_required && d.enrollment_token) {{
          await startGlobalEnroll(d.enrollment_token);
          return;
        }}
        if (!r.ok) {{
          showErr(d.error || d.message || (t('signIn') + ' (' + r.status + ')'));
          return;
        }}
        if (d.access_token) {{
          finishRedirect();
          return;
        }}
        showErr(t('unexpectedResponse'));
      }} catch (e) {{
        showErr(t('networkError'));
      }} finally {{
        submitBtn.disabled = false;
        submitBtn.textContent = t('signIn');
      }}
    }});

    mfaBackBtn.addEventListener('click', function() {{
      showErr('');
      showLogin();
    }});
    enrollBackBtn.addEventListener('click', function() {{
      showErr('');
      showLogin();
    }});

    mfaForm.addEventListener('submit', async function(ev) {{
      ev.preventDefault();
      showErr('');
      if (!stepUpToken) return;
      mfaBtn.disabled = true;
      mfaBtn.textContent = t('checking');
      try {{
        var totp = document.getElementById('totp').value.trim();
        var r = await postJson('/auth/login/mfa', {{
          step_up_token: stepUpToken,
          totp: totp,
          set_idp_session: true,
          audience: CFG.audience
        }});
        var d = r.data || {{}};
        if (!r.ok) {{
          showErr(d.error || d.message || (t('verify') + ' (' + r.status + ')'));
          return;
        }}
        if (d.access_token) {{
          finishRedirect();
          return;
        }}
        showErr(t('unexpectedResponse'));
      }} catch (e) {{
        showErr(t('networkError'));
      }} finally {{
        mfaBtn.disabled = false;
        mfaBtn.textContent = t('verify');
      }}
    }});

    enrollForm.addEventListener('submit', async function(ev) {{
      ev.preventDefault();
      showErr('');
      if (!enrollToken) return;
      enrollBtn.disabled = true;
      enrollBtn.textContent = t('checking');
      try {{
        var code = document.getElementById('enrollTotp').value.trim();
        var mode = enrollForm.dataset.mode || 'client';
        var r;
        if (mode === 'global') {{
          r = await postJson('/2fa/verify', {{ code: code, set_idp_session: true }}, {{
            'Authorization': 'Bearer ' + enrollToken
          }});
        }} else {{
          r = await postJson('/auth/client-totp-enroll/verify', {{
            code: code,
            set_idp_session: true,
            audience: CFG.audience
          }}, {{
            'Authorization': 'Bearer ' + enrollToken
          }});
        }}
        if (r.ok && r.data.access_token) {{
          finishRedirect();
          return;
        }}
        showErr((r && r.data && (r.data.error || r.data.message)) || t('unexpectedResponse'));
      }} catch (e) {{
        showErr(t('networkError'));
      }} finally {{
        enrollBtn.disabled = false;
        enrollBtn.textContent = t('verify');
      }}
    }});

    applyI18n();
  }})();
  </script>
</body>
</html>"##,
        locale = locale,
        dir = dir,
        page_title = t("pageTitle"),
        locale_select = locale_select,
        sign_in = t("signIn"),
        corporate = t("corporateAuth"),
        email = t("email"),
        password = t("password"),
        mfa_title = t("mfaTitle"),
        mfa_hint = t("mfaHint"),
        code = t("code"),
        verify = t("verify"),
        back = t("back"),
        enroll_title = t("totpRegTitle"),
        enroll_lead = t("enrollLead"),
        open_auth = t("openAuthenticator"),
        auth_code = t("authenticatorCode"),
        footer = t("footerNote"),
        return_to_json = return_to_json,
        tenant_id_json = tenant_id_json,
        audience_json = audience_json,
        oauth_client_id_json = oauth_client_id_json,
        locale_json = locale_json,
        show_switcher_json = show_switcher_json,
        messages_json = messages_json,
    );

    let mut res = Html(html).into_response();
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    if return_to.is_none() {
        *res.status_mut() = StatusCode::BAD_REQUEST;
    }
    Ok(res)
}

const IDP_SESSION_COOKIE: &str = "idp_session";

#[derive(Debug, Deserialize)]
pub struct OidcLogoutQuery {
    /// Optional browser redirect after clearing `idp_session` (http/https, no credentials).
    pub return_to: Option<String>,
}

fn clear_idp_session_set_cookie() -> String {
    format!("{IDP_SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")
}

fn validate_logout_return_to(raw: Option<&str>) -> Option<String> {
    let raw = raw.map(str::trim).filter(|s| !s.is_empty())?;
    let u = url::Url::parse(raw).ok()?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return None;
    }
    if !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    Some(raw.to_string())
}

/// Clears browser `idp_session` so the next OAuth authorize shows the login form again.
pub async fn oidc_logout(Query(q): Query<OidcLogoutQuery>) -> Result<Response, AppError> {
    let mut res = if let Some(to) = validate_logout_return_to(q.return_to.as_deref()) {
        axum::response::Redirect::temporary(&to).into_response()
    } else {
        (
            StatusCode::OK,
            Html(
                r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Signed out</title>
  <style>
    :root {
      color-scheme: light dark;
      --accent: 225 29 72;
      --bg: #f8fafc;
      --surface: #fff;
      --text: #0f172a;
      --text-muted: #64748b;
      font-family: Inter, ui-sans-serif, system-ui, sans-serif;
    }
    @media (prefers-color-scheme: dark) {
      :root { --bg: #020617; --surface: #0f172a; --text: #e2e8f0; --text-muted: #94a3b8; }
    }
    body {
      margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px;
      background: radial-gradient(1200px 600px at 10% -20%, rgb(var(--accent) / 0.08), transparent 45%), var(--bg);
      color: var(--text);
    }
    .card {
      width: min(380px, 100%); padding: 28px; border-radius: 12px; background: var(--surface);
      box-shadow: 0 24px 48px -20px rgb(15 23 42 / 0.18); text-align: center;
    }
    h1 { margin: 0 0 8px; font-size: 1.15rem; }
    p { margin: 0; color: var(--text-muted); font-size: 0.9rem; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Signed out</h1>
    <p>Session ended. You can close this window.</p>
  </div>
</body>
</html>"#,
            ),
        )
            .into_response()
    };
    let h = HeaderValue::from_str(&clear_idp_session_set_cookie())
        .map_err(|_| AppError::Internal("invalid Set-Cookie".into()))?;
    res.headers_mut().insert(header::SET_COOKIE, h);
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    Ok(res)
}
