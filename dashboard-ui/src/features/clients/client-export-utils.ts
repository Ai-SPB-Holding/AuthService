import type { ClientExportBundle, ClientExportEntry } from "@/shared/types/client-export";
import type { OAuthClientRow } from "@/shared/types/oauth-client";

/** Origin without trailing slash (matches browser `postMessage` `event.origin`). */
export function normalizeEmbeddedParentOrigin(origin: string): string {
  return origin.trim().replace(/\/+$/, "");
}

export function normalizeEmbeddedParentOrigins(origins: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of origins) {
    const o = normalizeEmbeddedParentOrigin(raw);
    if (!o || seen.has(o)) continue;
    seen.add(o);
    out.push(o);
  }
  return out;
}

/** Unique redirect URIs, stable order (first occurrence wins). */
export function dedupeRedirectUrls(urls: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of urls) {
    const u = raw.trim();
    if (!u || seen.has(u)) continue;
    seen.add(u);
    out.push(u);
  }
  return out;
}

function normalizeStringArray(value: unknown): string[] {
  if (Array.isArray(value)) {
    return value.filter((x): x is string => typeof x === "string" && x.trim().length > 0);
  }
  return [];
}

export function parseClientExportFile(raw: unknown): ClientExportEntry[] {
  if (!raw || typeof raw !== "object") {
    throw new Error('Invalid JSON: expected an object');
  }
  const obj = raw as { clients?: unknown };
  if (!Array.isArray(obj.clients)) {
    throw new Error('Invalid JSON: expected { "clients": [...] }');
  }
  if (obj.clients.length === 0) {
    throw new Error("JSON must contain at least one client");
  }
  return obj.clients as ClientExportEntry[];
}

export function downloadJsonFile(filename: string, data: unknown) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

export function exportFilename(prefix: string) {
  const date = new Date().toISOString().slice(0, 10);
  return `${prefix}-${date}.json`;
}

export function oauthClientRowToExportEntry(row: OAuthClientRow): ClientExportEntry {
  const redirect_urls = dedupeRedirectUrls(
    normalizeStringArray(row.allowed_redirect_uris).length
      ? normalizeStringArray(row.allowed_redirect_uris)
      : [row.redirect_uri].filter(Boolean),
  );
  const urls = redirect_urls;
  const embedded_parent_origins = normalizeStringArray(row.embedded_parent_origins);
  const schema = Array.isArray(row.user_schema)
    ? (row.user_schema as Array<{
        field_name?: string;
        field_type?: string;
        is_auth?: boolean;
        is_required?: boolean;
      }>).map((s) => ({
        field_name: s.field_name ?? "",
        field_type: s.field_type ?? "string",
        is_auth: Boolean(s.is_auth),
        is_required: Boolean(s.is_required),
      }))
    : [];

  return {
    client_id: row.client_id,
    client_type: row.client_type === "confidential" ? "confidential" : "public",
    redirect_urls: urls,
    scopes: row.scopes ?? "openid profile email",
    allow_user_registration: Boolean(row.allow_user_registration),
    mfa_policy: (row.mfa_policy as string) ?? "off",
    allow_client_totp_enrollment: row.allow_client_totp_enrollment !== false,
    embedded_login_enabled: Boolean(row.embedded_login_enabled),
    embedded_token_audience: row.embedded_token_audience ?? null,
    embedded_parent_origins,
    embedded_protocol_v2: Boolean(row.embedded_protocol_v2),
    embedded_ui_theme: row.embedded_ui_theme,
    token_endpoint_auth_method: row.token_endpoint_auth_method ?? "none",
    grant_types: row.grant_types ?? ["authorization_code", "refresh_token", "embedded_session"],
    response_types: ["code"],
    require_pkce: row.require_pkce !== false,
    pkce_methods: ["S256"],
    post_logout_redirect_uris: [],
    embedded_flow_mode: row.embedded_flow_mode ?? "code_exchange",
    use_v2_endpoints_only: Boolean(row.use_v2_endpoints_only),
    access_ttl_seconds: row.access_ttl_seconds ?? null,
    refresh_ttl_seconds: row.refresh_ttl_seconds ?? null,
    user_schema: schema,
  };
}

export function singleClientExportBundle(entry: ClientExportEntry): ClientExportBundle {
  return {
    version: 1,
    exported_at: new Date().toISOString(),
    clients: [entry],
  };
}

export function summarizeExportEntry(entry: ClientExportEntry): string {
  const lines = [
    `client_id: ${entry.client_id}`,
    `redirect_urls: ${entry.redirect_urls.join(", ") || "—"}`,
    `scopes: ${entry.scopes}`,
    `mfa_policy: ${entry.mfa_policy}`,
    `embedded_login: ${entry.embedded_login_enabled ? "on" : "off"}`,
  ];
  if (entry.embedded_login_enabled && entry.embedded_parent_origins.length) {
    lines.push(`parent_origins: ${entry.embedded_parent_origins.join(", ")}`);
  }
  return lines.join("\n");
}
