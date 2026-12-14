import { useMemo, useRef, useState } from "react";
import { useFieldArray, useForm, useWatch } from "react-hook-form";
import { useTranslation } from "react-i18next";

import { env } from "@/shared/config/env";
import { useAuthStore } from "@/features/auth/auth-store";

import {
  useClientsQuery,
  useCreateClientMutation,
  useDeleteClientMutation,
  useGenerateClientIdMutation,
  useImportClientsMutation,
  useUpdateClientMutation,
  exportClient,
  exportClients,
} from "@/features/clients/use-clients-query";
import {
  createDevPortalKeyForClient,
  type CreateDevPortalKeyResponse,
} from "@/features/dev-portal/dev-portal-admin-api";
import {
  downloadJsonFile,
  exportFilename,
  parseClientExportFile,
} from "@/features/clients/client-export-utils";
import type { ClientExportEntry, ImportClientsResponse } from "@/shared/types/client-export";
import { useServiceSettingsQuery } from "@/features/settings/use-settings-query";
import { useTenantsQuery } from "@/features/tenants/use-tenants-query";
import { getErrorMessage } from "@/shared/api/api-error";
import type { MfaPolicy } from "@/features/clients/clients-api";
import { setClientTenants } from "@/features/clients/clients-api";
import type { OAuthClientRow } from "@/shared/types/oauth-client";
import { Button } from "@/shared/ui/button";
import { Input } from "@/shared/ui/input";
import { Modal } from "@/shared/ui/modal";
import { DataTable } from "@/shared/ui/table";
import { EmptyState, InlineError, ListSkeleton } from "@/shared/ui/status-blocks";
import { SUPPORTED_LOCALES } from "@/features/i18n/locale-config";

type ClientForm = {
  client_id?: string;
  /** Empty = auto-create tenant (global admin) or admin token tenant. */
  tenant_id: string;
  client_type: "public" | "confidential";
  redirect_urls: { value: string }[];
  scope_flags: {
    openid: boolean;
    profile: boolean;
    email: boolean;
    read: boolean;
    write: boolean;
    users_read: boolean;
    users_write: boolean;
    users_delete: boolean;
    users_manage: boolean;
  };
  allow_user_registration: boolean;
  mfa_policy: MfaPolicy;
  allow_client_totp_enrollment: boolean;
  embedded_login_enabled: boolean;
  embedded_token_audience: string;
  embedded_parent_origins: { value: string }[];
  /** v2 postMessage protocol (envelope, INIT, THEME_UPDATE); see `docs/EMBEDDED_IFRAME_PROTOCOL.md` */
  embedded_protocol_v2: boolean;
  /** Whitelisted design tokens JSON (`{ "v": 1, ... }`); leave empty to use defaults */
  embedded_ui_theme_json: string;
  /** Default embedded login locale (stored in embedded_ui_theme.locale) */
  embedded_locale: string;
  /** Show language switcher on embedded login (embedded_ui_theme.show_locale_switcher) */
  embedded_show_locale_switcher: boolean;
  /** Empty = use server default (`AUTH__ACCESS_TTL_SECONDS`). */
  access_ttl_seconds: string;
  /** Empty = use server default (`AUTH__REFRESH_TTL_SECONDS`). */
  refresh_ttl_seconds: string;
  user_schema: { field_name: string; field_type: string; is_auth: boolean; is_required: boolean }[];
};

const AUTH_SCOPE_OPTIONS: Array<{ key: keyof ClientForm["scope_flags"]; label: string }> = [
  { key: "openid", label: "openid (OIDC)" },
  { key: "profile", label: "profile" },
  { key: "email", label: "email" },
  { key: "read", label: "read" },
  { key: "write", label: "write" },
  { key: "users_read", label: "users.read (SDK list/get)" },
  { key: "users_write", label: "users.write (SDK create/update/roles)" },
  { key: "users_delete", label: "users.delete (SDK delete)" },
  { key: "users_manage", label: "users.manage (all user admin)" },
];

function scopesToFlags(scopes: string): ClientForm["scope_flags"] {
  const s = new Set(scopes.split(/\s+/).map((x) => x.trim()).filter(Boolean));
  return {
    openid: s.has("openid"),
    profile: s.has("profile"),
    email: s.has("email"),
    read: s.has("read"),
    write: s.has("write"),
    users_read: s.has("users.read"),
    users_write: s.has("users.write"),
    users_delete: s.has("users.delete"),
    users_manage: s.has("users.manage"),
  };
}

function flagsToScopes(flags: ClientForm["scope_flags"]): string {
  const map: Record<keyof ClientForm["scope_flags"], string> = {
    openid: "openid",
    profile: "profile",
    email: "email",
    read: "read",
    write: "write",
    users_read: "users.read",
    users_write: "users.write",
    users_delete: "users.delete",
    users_manage: "users.manage",
  };
  return (Object.keys(map) as Array<keyof ClientForm["scope_flags"]>)
    .filter((k) => flags[k])
    .map((k) => map[k])
    .join(" ");
}

const defaultSchema = () => [
  { field_name: "email", field_type: "string", is_auth: true, is_required: true },
  { field_name: "password_hash", field_type: "password", is_auth: true, is_required: true },
];

const CLIENT_FORM_DEFAULTS: Required<ClientForm> = {
  client_id: "",
  tenant_id: "",
  client_type: "public",
  redirect_urls: [{ value: "" }],
  scope_flags: scopesToFlags("openid profile email"),
  allow_user_registration: false,
  mfa_policy: "off",
  allow_client_totp_enrollment: true,
  embedded_login_enabled: false,
  embedded_token_audience: "",
  embedded_parent_origins: [{ value: "" }],
  embedded_protocol_v2: false,
  embedded_ui_theme_json: "",
  embedded_locale: "",
  embedded_show_locale_switcher: true,
  access_ttl_seconds: "",
  refresh_ttl_seconds: "",
  user_schema: defaultSchema(),
};

function parseMfaPolicy(v: string | undefined): MfaPolicy {
  const s = (v ?? "off").toLowerCase();
  if (s === "optional" || s === "required" || s === "off") return s;
  return "off";
}

function embeddedPrefsFromTheme(theme: unknown): { locale: string; showSwitcher: boolean } {
  if (theme && typeof theme === "object" && !Array.isArray(theme)) {
    const o = theme as Record<string, unknown>;
    return {
      locale: typeof o.locale === "string" ? o.locale : "",
      showSwitcher: typeof o.show_locale_switcher === "boolean" ? o.show_locale_switcher : true,
    };
  }
  return { locale: "", showSwitcher: true };
}

function themeJsonWithoutLocalePrefs(theme: unknown): object | null {
  if (theme == null || typeof theme !== "object" || Array.isArray(theme)) return null;
  const copy = { ...(theme as Record<string, unknown>) };
  delete copy.locale;
  delete copy.show_locale_switcher;
  return Object.keys(copy).length > 0 ? copy : null;
}

function mergeEmbeddedUiTheme(
  themeJson: string,
  locale: string,
  showSwitcher: boolean,
): object | undefined {
  let base: Record<string, unknown> = {};
  const trimmed = themeJson.trim();
  if (trimmed) {
    base = JSON.parse(trimmed) as Record<string, unknown>;
  }
  const loc = locale.trim();
  if (loc) base.locale = loc;
  else delete base.locale;
  base.show_locale_switcher = showSwitcher;
  if (Object.keys(base).length === 0) return undefined;
  if (base.v == null) base.v = 1;
  return base;
}

function normalizeUris(v: unknown): string[] {
  if (Array.isArray(v)) return v.map(String);
  return [];
}

function formatRedirectUrisCell(v: unknown): string {
  const u = normalizeUris(v);
  return u.length ? u.join(", ") : "—";
}

function normalizeEmbeddedOriginsField(v: unknown): { value: string }[] {
  if (Array.isArray(v)) {
    const s = v.map((x) => String(x).trim()).filter(Boolean);
    return s.length ? s.map((x) => ({ value: x })) : [{ value: "" }];
  }
  return [{ value: "" }];
}

function authServiceOrigin(): string {
  try {
    return new URL(env.apiBaseUrl).origin;
  } catch {
    return env.apiBaseUrl.replace(/\/$/, "");
  }
}

/** HTML for an iframe pointing at this deployment’s `/embedded-login`. */
function embeddedIframeHtml(clientId: string): string {
  const id = clientId.trim();
  if (!id) return "";
  const base = env.apiBaseUrl.replace(/\/$/, "");
  const q = encodeURIComponent(id);
  return `<iframe
  src="${base}/embedded-login?client_id=${q}"
  title="Sign in"
  width="400"
  height="640"
  style="border:0;max-width:100%;border-radius:8px"
></iframe>`;
}

function embeddedPostMessageListenerSnippet(): string {
  const origin = authServiceOrigin();
  return `window.addEventListener("message", (event) => {
  if (event.origin !== "${origin}") return;
  const d = event.data || {};
  if (d.type === "AUTH_SUCCESS") {
    // Send tokens to your backend or store securely — never log in production
    console.log("AUTH_SUCCESS");
  }
  if (d.type === "AUTH_ERROR") {
    console.error(d.error, d.message);
  }
});`;
}

function EmbeddedEmbedPanel({ clientId }: { clientId: string }) {
  const { t } = useTranslation("admin");
  const iframe = embeddedIframeHtml(clientId);
  const listener = embeddedPostMessageListenerSnippet();
  const origin = authServiceOrigin();
  if (!clientId.trim()) {
    return (
      <p className="text-xs text-slate-500 dark:text-slate-400">
        Save a <strong>client ID</strong> to generate the embed code. If <code>/embedded-login</code> shows “Embedded iframe login is
        disabled”, enable it below and add parent origins (<code>{origin}</code> + your app).
      </p>
    );
  }
  return (
    <div className="mt-3 space-y-2 border-t border-slate-200 pt-3 dark:border-slate-700">
      <p className="text-xs font-medium text-slate-600 dark:text-slate-400">{t("clients.frontendEmbed")}</p>
      <p className="text-xs text-slate-500 dark:text-slate-400">
        Requires <strong>Embedded iframe login</strong> on + <strong>Parent origins</strong> listing this API origin (
        <code className="text-xs">{origin}</code>) and every URL where the iframe is shown. The <strong>Register</strong> tab
        appears only if <strong>Allow user registration</strong> is enabled; registration completes after email code
        verification inside the iframe.
      </p>
      <label className="block text-xs text-slate-500">{t("clients.iframeHtml")}</label>
      <textarea
        readOnly
        className="min-h-[100px] w-full rounded-md border border-slate-300 bg-slate-50 px-2 py-1.5 font-mono text-xs dark:border-slate-700 dark:bg-slate-950"
        value={iframe}
      />
      <Button
        type="button"
        variant="outline"
        className="text-xs"
        onClick={() => void navigator.clipboard.writeText(iframe)}
      >
        {t("clients.copyIframeHtml")}
      </Button>
      <label className="mt-2 block text-xs text-slate-500">{t("clients.parentPageListener")}</label>
      <textarea
        readOnly
        className="min-h-[160px] w-full rounded-md border border-slate-300 bg-slate-50 px-2 py-1.5 font-mono text-xs dark:border-slate-700 dark:bg-slate-950"
        value={listener}
      />
      <Button
        type="button"
        variant="outline"
        className="text-xs"
        onClick={() => void navigator.clipboard.writeText(listener)}
      >
        {t("clients.copyListener")}
      </Button>
    </div>
  );
}

/** Reject wildcards, fragments, and allow only https (or http on localhost) for dev. */
function assertSafeRedirectUris(uris: string[]) {
  for (const u of uris) {
    if (u.includes("*")) {
      throw new Error("Redirect URIs must not contain wildcards.");
    }
    let parsed: URL;
    try {
      parsed = new URL(u);
    } catch {
      throw new Error(`Invalid redirect URL: ${u}`);
    }
    if (parsed.hash) {
      throw new Error("Redirect URIs must not include a fragment.");
    }
    if (parsed.protocol === "https:") continue;
    if (parsed.protocol === "http:") {
      const h = parsed.hostname;
      if (h === "localhost" || h === "127.0.0.1" || h === "[::1]") continue;
    }
    throw new Error("Use https for redirect URIs, or http://localhost in development only.");
  }
}

/** Empty string → `null` (server default). */
function parseOptionalTtlSeconds(raw: string, label: string): number | null {
  const t = raw.trim();
  if (t === "") return null;
  if (!/^\d+$/.test(t)) {
    throw new Error(`${label} must be digits only (seconds), or empty for server default.`);
  }
  const n = Number.parseInt(t, 10);
  if (n > 2_147_483_647) {
    throw new Error(`${label} is too large.`);
  }
  return n;
}

function buildPayload(values: ClientForm, opts?: { includeTenantId?: boolean }): {
  client_id?: string;
  tenant_id?: string;
  client_type: "public" | "confidential";
  redirect_uri?: string;
  redirect_urls: string[];
  scopes?: string;
  allow_user_registration: boolean;
  mfa_policy: MfaPolicy;
  allow_client_totp_enrollment: boolean;
  embedded_login_enabled: boolean;
  embedded_token_audience: string;
  embedded_parent_origins: string[];
  user_schema: { field_name: string; field_type: string; is_auth: boolean; is_required: boolean }[];
  embedded_protocol_v2: boolean;
  embedded_ui_theme?: object;
  access_ttl_seconds: number | null;
  refresh_ttl_seconds: number | null;
} {
  const redirect_urls = values.redirect_urls.map((x) => x.value.trim()).filter(Boolean);
  if (redirect_urls.length === 0) throw new Error("At least one redirect URL is required.");
  const schema = values.allow_user_registration ? values.user_schema : [];
  if (values.allow_user_registration) {
    const authCount = schema.filter((s) => s.is_auth).length;
    if (authCount < 1) throw new Error("At least one auth field is required.");
    const hasEmailAuth = schema.some((s) => s.field_name.trim().toLowerCase() === "email" && s.is_auth);
    if (!hasEmailAuth && authCount < 1) {
      throw new Error("If email auth is disabled, another auth field must be enabled.");
    }
  }
  const scopes = flagsToScopes(values.scope_flags).trim();
  const embedded_parent_origins = values.embedded_parent_origins.map((x) => x.value.trim()).filter(Boolean);
  if (values.embedded_login_enabled && embedded_parent_origins.length === 0) {
    throw new Error("Embedded iframe login needs at least one parent origin (e.g. https://app.example.com).");
  }
  const payload: {
    client_id?: string;
    tenant_id?: string;
    client_type: "public" | "confidential";
    redirect_uri?: string;
    redirect_urls: string[];
    scopes?: string;
    allow_user_registration: boolean;
    mfa_policy: MfaPolicy;
    allow_client_totp_enrollment: boolean;
    embedded_login_enabled: boolean;
    embedded_token_audience: string;
    embedded_parent_origins: string[];
    user_schema: { field_name: string; field_type: string; is_auth: boolean; is_required: boolean }[];
    embedded_protocol_v2: boolean;
    embedded_ui_theme?: object;
    access_ttl_seconds: number | null;
    refresh_ttl_seconds: number | null;
  } = {
    client_id: values.client_id?.trim() || undefined,
    client_type: values.client_type,
    redirect_uri: redirect_urls[0],
    redirect_urls,
    allow_user_registration: values.allow_user_registration,
    mfa_policy: values.mfa_policy,
    allow_client_totp_enrollment: values.allow_client_totp_enrollment,
    embedded_login_enabled: values.embedded_login_enabled,
    embedded_token_audience: values.embedded_token_audience.trim(),
    embedded_parent_origins,
    embedded_protocol_v2: values.embedded_protocol_v2,
    access_ttl_seconds: parseOptionalTtlSeconds(values.access_ttl_seconds, "Access token TTL"),
    refresh_ttl_seconds: parseOptionalTtlSeconds(values.refresh_ttl_seconds, "Refresh token TTL"),
    user_schema: schema.map((f) => ({
      field_name: f.field_name.trim(),
      field_type: f.field_type.trim(),
      is_auth: f.is_auth,
      is_required: f.is_required,
    })),
  };
  const themeStr = values.embedded_ui_theme_json.trim();
  if (themeStr || values.embedded_locale.trim() || !values.embedded_show_locale_switcher) {
    try {
      const merged = mergeEmbeddedUiTheme(
        themeStr,
        values.embedded_locale,
        values.embedded_show_locale_switcher,
      );
      if (merged) payload.embedded_ui_theme = merged;
    } catch {
      throw new Error("Embedded UI theme must be valid JSON (see docs/EMBEDDED_IFRAME_PROTOCOL.md).");
    }
  }
  if (scopes) payload.scopes = scopes;
  if (opts?.includeTenantId && values.tenant_id.trim()) {
    payload.tenant_id = values.tenant_id.trim();
  }
  assertSafeRedirectUris(redirect_urls);
  return payload;
}

function clientToForm(c: OAuthClientRow): ClientForm {
  const all = normalizeUris(c.allowed_redirect_uris);
  const prefs = embeddedPrefsFromTheme(c.embedded_ui_theme);
  const themeForJson = themeJsonWithoutLocalePrefs(c.embedded_ui_theme);
  return {
    client_id: c.client_id,
    tenant_id: c.tenant_id,
    client_type: c.client_type === "confidential" ? "confidential" : "public",
    redirect_urls: all.length ? all.map((u) => ({ value: u })) : [{ value: c.redirect_uri }],
    scope_flags: scopesToFlags(c.scopes ?? ""),
    allow_user_registration: Boolean(c.allow_user_registration),
    mfa_policy: parseMfaPolicy(c.mfa_policy as string | undefined),
    allow_client_totp_enrollment: c.allow_client_totp_enrollment !== false,
    embedded_login_enabled: Boolean(c.embedded_login_enabled),
    embedded_token_audience: (c.embedded_token_audience ?? "").trim(),
    embedded_parent_origins: normalizeEmbeddedOriginsField(c.embedded_parent_origins),
    embedded_protocol_v2: Boolean(c.embedded_protocol_v2),
    embedded_ui_theme_json: themeForJson != null ? JSON.stringify(themeForJson, null, 2) : "",
    embedded_locale: prefs.locale,
    embedded_show_locale_switcher: prefs.showSwitcher,
    access_ttl_seconds: c.access_ttl_seconds != null ? String(c.access_ttl_seconds) : "",
    refresh_ttl_seconds: c.refresh_ttl_seconds != null ? String(c.refresh_ttl_seconds) : "",
    user_schema: Array.isArray(c.user_schema)
      ? (c.user_schema as Array<{ field_name?: string; field_type?: string; is_auth?: boolean; is_required?: boolean }>).map((s) => ({
          field_name: s.field_name ?? "",
          field_type: s.field_type ?? "string",
          is_auth: Boolean(s.is_auth),
          is_required: Boolean(s.is_required),
        }))
      : defaultSchema(),
  };
}

export function ClientsPage() {
  const { t } = useTranslation("admin");
  const { t: tCommon } = useTranslation("common");
  const { data, isLoading, error, isError, refetch } = useClientsQuery();
  const { data: svcSettings } = useServiceSettingsQuery();
  const isGlobalAdmin = useAuthStore((s) => s.isDeploymentGlobalAdmin);
  const { data: tenants = [] } = useTenantsQuery(isGlobalAdmin);
  const tenantNameById = useMemo(() => new Map(tenants.map((t) => [t.id, t.name])), [tenants]);
  const createM = useCreateClientMutation();
  const generateClientIdM = useGenerateClientIdMutation();
  const updateM = useUpdateClientMutation();
  const deleteM = useDeleteClientMutation();
  const importM = useImportClientsMutation();
  const importInputRef = useRef<HTMLInputElement>(null);

  const [exportBusy, setExportBusy] = useState(false);
  const [importPreview, setImportPreview] = useState<ClientExportEntry[] | null>(null);
  const [importResult, setImportResult] = useState<ImportClientsResponse | null>(null);
  const [importError, setImportError] = useState<string | null>(null);

  const ttlHint = useMemo(() => {
    if (!svcSettings) {
      return "Leave empty to use server defaults (AUTH__ACCESS_TTL_SECONDS / AUTH__REFRESH_TTL_SECONDS).";
    }
    return `Leave empty for server defaults: access ${svcSettings.default_access_ttl_seconds}s, refresh ${svcSettings.default_refresh_ttl_seconds}s. Per-client max: access ≤ ${svcSettings.max_client_access_ttl_seconds}s, refresh ≤ ${svcSettings.max_client_refresh_ttl_seconds}s.`;
  }, [svcSettings]);

  const [openCreate, setOpenCreate] = useState(false);
  const [editing, setEditing] = useState<OAuthClientRow | null>(null);
  const [tenantsClient, setTenantsClient] = useState<OAuthClientRow | null>(null);
  const [selectedTenantIds, setSelectedTenantIds] = useState<string[]>([]);
  const [tenantsBusy, setTenantsBusy] = useState(false);
  const [deleting, setDeleting] = useState<OAuthClientRow | null>(null);
  const [createdClient, setCreatedClient] = useState<{
    clientId: string;
    serverMetadataUrl: string;
    clientSecret?: string;
  } | null>(null);
  const [devKeyResult, setDevKeyResult] = useState<CreateDevPortalKeyResponse | null>(null);
  const [devKeyBusy, setDevKeyBusy] = useState<string | null>(null);

  const formCreate = useForm<ClientForm>({
    defaultValues: CLIENT_FORM_DEFAULTS,
  });
  const createRedirects = useFieldArray({ control: formCreate.control, name: "redirect_urls" });
  const createEmbeddedOrigins = useFieldArray({ control: formCreate.control, name: "embedded_parent_origins" });
  const createSchema = useFieldArray({ control: formCreate.control, name: "user_schema" });
  const allowReg = formCreate.watch("allow_user_registration");
  const schemaPreview = useMemo(() => {
    const fields = formCreate.getValues("user_schema") ?? [];
    return {
      auth_fields: fields.filter((f) => f.is_auth).map((f) => f.field_name),
      required_fields: fields.filter((f) => f.is_required).map((f) => f.field_name),
    };
  }, [formCreate.watch("user_schema")]);
  const formEdit = useForm<ClientForm>();
  const editEmbeddedOrigins = useFieldArray({ control: formEdit.control, name: "embedded_parent_origins" });
  const watchedCreateClientId = useWatch({ control: formCreate.control, name: "client_id" }) ?? "";
  const watchedEditClientId = useWatch({ control: formEdit.control, name: "client_id" }) ?? "";

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <p className="text-sm text-slate-600 dark:text-slate-400">
          OAuth2 clients: public metadata and masked client secret.
          {isGlobalAdmin
            ? " As deployment admin, pick a tenant when creating a client (one client belongs to one tenant group)."
            : " Tenant is taken from your admin login token."}
        </p>
        <div className="flex flex-wrap gap-2">
          <Button
            variant="outline"
            type="button"
            disabled={exportBusy}
            onClick={async () => {
              setExportBusy(true);
              try {
                const bundle = await exportClients();
                downloadJsonFile(exportFilename("clients-export"), bundle);
              } catch (e) {
                setImportError(getErrorMessage(e));
              } finally {
                setExportBusy(false);
              }
            }}
          >
            {exportBusy ? "Exporting…" : "Export all JSON"}
          </Button>
          <Button variant="outline" type="button" onClick={() => importInputRef.current?.click()}>
            Import JSON
          </Button>
          <input
            ref={importInputRef}
            type="file"
            accept=".json,application/json"
            className="hidden"
            onChange={async (e) => {
              const file = e.target.files?.[0];
              e.target.value = "";
              if (!file) return;
              setImportError(null);
              try {
                const text = await file.text();
                const parsed = JSON.parse(text) as unknown;
                setImportPreview(parseClientExportFile(parsed));
              } catch (err) {
                setImportError(err instanceof Error ? err.message : "Could not read import file");
              }
            }}
          />
          <Button onClick={() => setOpenCreate(true)}>{t("clients.newClient")}</Button>
        </div>
      </div>

      {importError && (
        <InlineError message={importError} title="Import / export error">
          <Button className="mt-3" variant="outline" type="button" onClick={() => setImportError(null)}>
            {tCommon("actions.dismiss")}
          </Button>
        </InlineError>
      )}

      {isError && error && (
        <InlineError message={getErrorMessage(error)} title={t("clients.loadError")}>
          <Button className="mt-3" variant="outline" type="button" onClick={() => void refetch()}>
            {tCommon("errors.tryAgain")}
          </Button>
        </InlineError>
      )}

      {isLoading && <ListSkeleton rows={5} />}

      {!isError && !isLoading && (data?.length ?? 0) === 0 && (
        <EmptyState
          title={t("clients.empty")}
          description={t("clients.emptyDescription")}
        />
      )}

      {!isError && !isLoading && (data?.length ?? 0) > 0 && (
        <DataTable<OAuthClientRow>
          data={data ?? []}
          columns={[
            { key: "client_id", title: t("clients.clientId") },
            ...(isGlobalAdmin
              ? [
                  {
                    key: "tenant_id" as const,
                    title: "Home tenant",
                    render: (row: OAuthClientRow) => (
                      <span className="text-xs">
                        {tenantNameById.get(row.tenant_id) ?? row.tenant_id.slice(0, 8)}
                      </span>
                    ),
                  },
                  {
                    key: "allowed_tenant_ids" as const,
                    title: "Allowed tenants",
                    render: (row: OAuthClientRow) => {
                      const ids = row.allowed_tenant_ids?.length
                        ? row.allowed_tenant_ids
                        : [row.tenant_id];
                      return (
                        <span className="text-xs">
                          {ids
                            .map((id) => tenantNameById.get(id) ?? id.slice(0, 8))
                            .join(", ")}
                        </span>
                      );
                    },
                  },
                ]
              : []),
            { key: "client_type", title: t("clients.type") },
            { key: "client_secret_masked", title: t("clients.secret") },
            { key: "redirect_uri", title: t("clients.primaryRedirect") },
            {
              key: "allowed_redirect_uris",
              title: t("clients.allowedRedirectUris"),
              render: (row) => <span className="font-mono text-xs">{formatRedirectUrisCell(row.allowed_redirect_uris)}</span>,
            },
            { key: "scopes", title: t("clients.scopes") },
            {
              key: "mfa_policy",
              title: t("clients.mfaPolicy"),
              render: (row) => <span className="text-xs">{parseMfaPolicy(row.mfa_policy as string | undefined)}</span>,
            },
            {
              key: "embedded_login_enabled",
              title: t("clients.iframeLogin"),
              render: (row) => (
                <span className="text-xs">{row.embedded_login_enabled ? "On" : "—"}</span>
              ),
            },
            {
              key: "actions" as const,
              title: t("clients.actions"),
              render: (row) => (
                <div className="flex flex-wrap gap-2">
                  <Button variant="outline" type="button" onClick={() => { setEditing(row); formEdit.reset(clientToForm(row)); }}>
                    {tCommon("actions.edit")}
                  </Button>
                  {isGlobalAdmin ? (
                    <Button
                      variant="outline"
                      type="button"
                      onClick={() => {
                        setTenantsClient(row);
                        setSelectedTenantIds(
                          row.allowed_tenant_ids?.length
                            ? [...row.allowed_tenant_ids]
                            : [row.tenant_id],
                        );
                      }}
                    >
                      Tenants
                    </Button>
                  ) : null}
                  <Button
                    variant="outline"
                    type="button"
                    disabled={devKeyBusy === row.id}
                    onClick={async () => {
                      setDevKeyBusy(row.id);
                      setImportError(null);
                      try {
                        const res = await createDevPortalKeyForClient(row.id);
                        setDevKeyResult(res);
                      } catch (e) {
                        setImportError(getErrorMessage(e));
                      } finally {
                        setDevKeyBusy(null);
                      }
                    }}
                  >
                    {devKeyBusy === row.id ? "…" : "Dev key"}
                  </Button>
                  <Button
                    variant="outline"
                    type="button"
                    onClick={async () => {
                      try {
                        const bundle = await exportClient(row.id);
                        downloadJsonFile(exportFilename(`client-${row.client_id}`), bundle);
                      } catch (e) {
                        setImportError(getErrorMessage(e));
                      }
                    }}
                  >
                    Export
                  </Button>
                  <Button variant="danger" type="button" onClick={() => setDeleting(row)}>
                    {tCommon("actions.delete")}
                  </Button>
                </div>
              ),
            },
          ]}
        />
      )}

      {openCreate && (
        <Modal title={t("clients.createTitle")} onClose={() => setOpenCreate(false)}>
          {formCreate.formState.errors.root?.message && (
            <p className="mb-3 text-sm text-red-600 dark:text-red-400" role="alert">
              {formCreate.formState.errors.root.message}
            </p>
          )}
          <form
            className="space-y-3"
            onSubmit={formCreate.handleSubmit(async (values) => {
              formCreate.clearErrors("root");
              let payload: ReturnType<typeof buildPayload>;
              try {
                payload = buildPayload(values, { includeTenantId: isGlobalAdmin });
              } catch (e) {
                formCreate.setError("root", { message: e instanceof Error ? e.message : "Invalid input" });
                return;
              }
              try {
                const res = await createM.mutateAsync(payload);
                setOpenCreate(false);
                formCreate.reset(CLIENT_FORM_DEFAULTS);
                setCreatedClient({
                  clientId: res.client_id,
                  serverMetadataUrl: res.server_metadata_url,
                  clientSecret: res.client_secret,
                });
              } catch (e) {
                formCreate.setError("root", { message: getErrorMessage(e) });
              }
            })}
            noValidate
          >
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-[1fr_auto]">
              <Input placeholder="Client ID (empty = server generate)" {...formCreate.register("client_id")} />
              <Button
                type="button"
                variant="outline"
                disabled={generateClientIdM.isPending}
                onClick={async () => {
                  const v = await generateClientIdM.mutateAsync();
                  formCreate.setValue("client_id", v.client_id, { shouldDirty: true });
                }}
              >
                {tCommon("actions.generate")}
              </Button>
            </div>
            <label className="text-xs text-slate-500">{t("clients.clientType")}</label>
            <select
              className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
              {...formCreate.register("client_type")}
            >
              <option value="public">Public (PKCE)</option>
              <option value="confidential">Confidential (Client Secret)</option>
            </select>
            {isGlobalAdmin ? (
              <div>
                <label className="mb-1 block text-xs text-slate-500">Tenant group</label>
                <select
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
                  {...formCreate.register("tenant_id")}
                >
                  <option value="">Auto-create tenant (named after client ID)</option>
                  {tenants.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name} ({t.id.slice(0, 8)}…)
                    </option>
                  ))}
                </select>
                <p className="mt-1 text-xs text-slate-500">
                  Each OAuth client belongs to exactly one tenant. Users and SDK user-admin API calls are scoped to that tenant.
                </p>
              </div>
            ) : null}
            <div className="rounded-md border border-slate-200 p-3 dark:border-slate-800">
              <p className="mb-1 text-xs font-medium text-slate-600 dark:text-slate-400">Token lifetimes (OAuth2 / OIDC)</p>
              <p className="mb-2 text-xs text-slate-500 dark:text-slate-400">{ttlHint}</p>
              <label className="mb-1 block text-xs text-slate-500">Access token TTL (seconds)</label>
              <Input placeholder="default" inputMode="numeric" {...formCreate.register("access_ttl_seconds")} />
              <label className="mb-1 mt-2 block text-xs text-slate-500">Refresh token TTL (seconds)</label>
              <Input placeholder="default" inputMode="numeric" {...formCreate.register("refresh_ttl_seconds")} />
            </div>
            <div>
              <label className="mb-2 block text-xs text-slate-500">{t("clients.authorizationScopes")}</label>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {AUTH_SCOPE_OPTIONS.map((scope) => (
                  <label key={scope.key} className="flex items-center gap-2 text-sm">
                    <input type="checkbox" {...formCreate.register(`scope_flags.${scope.key}`)} />
                    {scope.label}
                  </label>
                ))}
              </div>
            </div>
            <div>
              <label className="mb-2 block text-xs text-slate-500">{t("clients.redirectUrls")}</label>
              <div className="space-y-2">
                {createRedirects.fields.map((f, idx) => (
                  <div key={f.id} className="flex gap-2">
                    <Input placeholder="https://app.example.com/callback" {...formCreate.register(`redirect_urls.${idx}.value`)} />
                    <Button type="button" variant="outline" onClick={() => createRedirects.remove(idx)} disabled={createRedirects.fields.length <= 1}>
                      {tCommon("actions.remove")}
                    </Button>
                  </div>
                ))}
                <Button type="button" variant="outline" onClick={() => createRedirects.append({ value: "" })}>
                  {t("clients.addUrl")}
                </Button>
              </div>
            </div>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" {...formCreate.register("allow_user_registration")} />
              {t("clients.allowUserRegistration")}
            </label>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              When embedded iframe login is enabled, this also shows the <strong>Register</strong> tab on{" "}
              <code className="text-xs">/embedded-login</code> (email verification is required before sign-in).
            </p>
            <div className="rounded-md border border-slate-200 p-3 dark:border-slate-800">
              <p className="mb-2 text-xs font-medium text-slate-600 dark:text-slate-400">{t("clients.clientTwoFactor")}</p>
              <label className="mb-1 block text-xs text-slate-500">{t("clients.policy")}</label>
              <select
                className="mb-2 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
                {...formCreate.register("mfa_policy")}
              >
                <option value="off">{t("clients.off")}</option>
                <option value="optional">{t("clients.optional")}</option>
                <option value="required">{t("clients.required")}</option>
              </select>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" {...formCreate.register("allow_client_totp_enrollment")} />
                {t("clients.allowAuthenticatorEnrollment")}
              </label>
            </div>
            <div className="rounded-md border border-slate-200 p-3 dark:border-slate-800">
              <p className="mb-2 text-xs font-medium text-slate-600 dark:text-slate-400">{t("clients.embeddedIframeLogin")}</p>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" {...formCreate.register("embedded_login_enabled")} />
                {t("clients.enableEmbeddedLogin")}
              </label>
              <label className="mb-1 mt-2 block text-xs text-slate-500">JWT audience override (optional; default = client ID)</label>
              <Input placeholder="e.g. my-api" {...formCreate.register("embedded_token_audience")} />
              <label className="mb-1 mt-2 block text-xs text-slate-500">{t("clients.parentOrigins")}</label>
              <p className="mb-2 text-xs text-slate-500">Exact origins or <code className="text-xs">https://*.example.com</code></p>
              <div className="space-y-2">
                {createEmbeddedOrigins.fields.map((f, idx) => (
                  <div key={f.id} className="flex gap-2">
                    <Input placeholder="https://app.example.com" {...formCreate.register(`embedded_parent_origins.${idx}.value`)} />
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() => createEmbeddedOrigins.remove(idx)}
                      disabled={createEmbeddedOrigins.fields.length <= 1}
                    >
                      Remove
                    </Button>
                  </div>
                ))}
                <Button type="button" variant="outline" onClick={() => createEmbeddedOrigins.append({ value: "" })}>
                  {t("clients.addOrigin")}
                </Button>
              </div>
              <label className="mt-3 flex items-center gap-2 text-sm">
                <input type="checkbox" {...formCreate.register("embedded_protocol_v2")} />
                Embedded protocol v2 (envelope, INIT, THEME_UPDATE; see docs)
              </label>
              <label className="mb-1 mt-2 block text-xs text-slate-500">{t("clients.embeddedDefaultLocale")}</label>
              <select
                className="mb-2 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
                {...formCreate.register("embedded_locale")}
              >
                <option value="">{t("clients.embeddedLocaleInherit")}</option>
                {SUPPORTED_LOCALES.map((loc) => (
                  <option key={loc} value={loc}>
                    {tCommon(`language.names.${loc}`)}
                  </option>
                ))}
              </select>
              <label className="mb-2 flex items-center gap-2 text-sm">
                <input type="checkbox" {...formCreate.register("embedded_show_locale_switcher")} />
                {t("clients.embeddedShowLocaleSwitcher")}
              </label>
              <label className="mb-1 mt-2 block text-xs text-slate-500">{t("clients.uiTheme")}</label>
              <textarea
                className="min-h-[100px] w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-xs dark:border-slate-700 dark:bg-slate-900"
                placeholder='{"v":1,"colorScheme":"light","colors":{"primary":"#0f3d8a"}}'
                {...formCreate.register("embedded_ui_theme_json")}
              />
              <EmbeddedEmbedPanel clientId={watchedCreateClientId} />
            </div>
            {allowReg && (
              <div className="space-y-3 rounded-md border border-slate-200 p-3 dark:border-slate-800">
                <div className="flex flex-wrap gap-2">
                  <Button type="button" variant="outline" onClick={() => formCreate.setValue("user_schema", defaultSchema())}>Preset: Standard login</Button>
                  <Button type="button" variant="outline" onClick={() => formCreate.setValue("user_schema", [
                    { field_name: "username", field_type: "string", is_auth: true, is_required: true },
                    { field_name: "password_hash", field_type: "password", is_auth: true, is_required: true },
                  ])}>Preset: Username login</Button>
                  <Button type="button" variant="outline" onClick={() => formCreate.setValue("user_schema", [
                    { field_name: "phone", field_type: "string", is_auth: true, is_required: true },
                    { field_name: "password_hash", field_type: "password", is_auth: true, is_required: true },
                  ])}>Preset: Phone login</Button>
                </div>
                <table className="w-full text-xs">
                  <thead>
                    <tr className="text-left text-slate-500"><th>Field</th><th>Type</th><th>Auth</th><th>Required</th><th /></tr>
                  </thead>
                  <tbody>
                    {createSchema.fields.map((row, idx) => (
                      <tr key={row.id}>
                        <td><Input placeholder="email" {...formCreate.register(`user_schema.${idx}.field_name`)} /></td>
                        <td><Input placeholder="string" {...formCreate.register(`user_schema.${idx}.field_type`)} /></td>
                        <td className="px-2"><input type="checkbox" {...formCreate.register(`user_schema.${idx}.is_auth`)} /></td>
                        <td className="px-2"><input type="checkbox" {...formCreate.register(`user_schema.${idx}.is_required`)} /></td>
                        <td><Button type="button" variant="outline" onClick={() => createSchema.remove(idx)}>Delete</Button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <Button type="button" variant="outline" onClick={() => createSchema.append({ field_name: "", field_type: "string", is_auth: false, is_required: false })}>
                  Add field
                </Button>
                <div>
                  <p className="mb-1 text-xs text-slate-500">Preview JSON</p>
                  <pre className="rounded bg-slate-100 p-2 text-xs dark:bg-slate-950">{JSON.stringify(schemaPreview, null, 2)}</pre>
                </div>
              </div>
            )}
            <Button type="submit" className="w-full" disabled={createM.isPending}>
              {createM.isPending ? tCommon("actions.processing") : tCommon("actions.create")}
            </Button>
          </form>
        </Modal>
      )}

      {createdClient && (
        <Modal
          title={createdClient.clientSecret ? "Client created (save secret now)" : "Client created"}
          onClose={() => setCreatedClient(null)}
        >
          <p className="mb-2 text-sm text-slate-600 dark:text-slate-400">
            Client ID: <span className="font-mono">{createdClient.clientId}</span>
          </p>
          <div className="mb-3 rounded-md border border-slate-200 p-2 dark:border-slate-700">
            <p className="mb-1 text-xs font-medium text-slate-600 dark:text-slate-400">OIDC discovery (server metadata URL)</p>
            <p className="mb-2 break-all font-mono text-xs text-slate-700 dark:text-slate-300">{createdClient.serverMetadataUrl}</p>
            <p className="mb-2 text-xs text-slate-500 dark:text-slate-400">
              Point your SDK at this URL. If <code className="text-xs">OIDC__SERVER_METADATA_URL</code> is set on the server, the document may be
              proxied from elsewhere; the URL is still the entry point for this deployment.
            </p>
            <Button
              type="button"
              variant="outline"
              className="text-xs"
              onClick={async () => navigator.clipboard.writeText(createdClient.serverMetadataUrl)}
            >
              Copy metadata URL
            </Button>
          </div>
          {createdClient.clientSecret ? (
            <>
              <p className="mb-2 text-sm text-red-600 dark:text-red-400">{t("clients.secretWarning")}</p>
              <textarea
                className="min-h-[88px] w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-xs dark:border-slate-700 dark:bg-slate-900"
                readOnly
                value={createdClient.clientSecret}
              />
            </>
          ) : null}
          <EmbeddedEmbedPanel clientId={createdClient.clientId} />
          <div className="mt-3 flex flex-wrap gap-2">
            {createdClient.clientSecret ? (
              <Button
                type="button"
                variant="outline"
                onClick={async () => createdClient.clientSecret && navigator.clipboard.writeText(createdClient.clientSecret)}
              >
                Copy secret
              </Button>
            ) : null}
            <Button type="button" onClick={() => setCreatedClient(null)}>
              {tCommon("actions.close")}
            </Button>
          </div>
        </Modal>
      )}

      {tenantsClient && (
        <Modal title={`Allowed tenants — ${tenantsClient.client_id}`} onClose={() => setTenantsClient(null)}>
          <div className="space-y-4">
            <p className="text-sm text-slate-600 dark:text-slate-400">
              Users from selected tenant groups can authorize with this OAuth client. Home tenant{" "}
              <code className="text-xs">
                {tenantNameById.get(tenantsClient.tenant_id) ?? tenantsClient.tenant_id}
              </code>{" "}
              is always included.
            </p>
            <div className="max-h-64 space-y-2 overflow-y-auto">
              {tenants.map((t) => {
                const checked = selectedTenantIds.includes(t.id);
                const isHome = t.id === tenantsClient.tenant_id;
                return (
                  <label key={t.id} className="flex items-center gap-2 text-sm">
                    <input
                      type="checkbox"
                      checked={checked || isHome}
                      disabled={isHome || tenantsBusy}
                      onChange={() => {
                        if (isHome) return;
                        setSelectedTenantIds((prev) =>
                          checked ? prev.filter((id) => id !== t.id) : [...prev, t.id],
                        );
                      }}
                    />
                    <span>
                      {t.name}
                      {isHome ? " (home)" : ""}
                    </span>
                    <code className="text-[11px] text-slate-500">{t.id.slice(0, 8)}…</code>
                  </label>
                );
              })}
            </div>
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" onClick={() => setTenantsClient(null)}>
                {tCommon("actions.cancel")}
              </Button>
              <Button
                type="button"
                disabled={tenantsBusy}
                onClick={async () => {
                  setTenantsBusy(true);
                  setImportError(null);
                  try {
                    const ids = Array.from(
                      new Set([tenantsClient.tenant_id, ...selectedTenantIds]),
                    );
                    await setClientTenants(tenantsClient.id, ids);
                    setTenantsClient(null);
                    await refetch();
                  } catch (e) {
                    setImportError(getErrorMessage(e));
                  } finally {
                    setTenantsBusy(false);
                  }
                }}
              >
                {tCommon("actions.save")}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {editing && (
        <Modal title={t("clients.editTitle")} onClose={() => setEditing(null)}>
          {formEdit.formState.errors.root?.message && (
            <p className="mb-3 text-sm text-red-600 dark:text-red-400" role="alert">
              {formEdit.formState.errors.root.message}
            </p>
          )}
          <p className="mb-2 text-sm text-slate-600 dark:text-slate-400">Secret: {editing.client_secret_masked}</p>
          {isGlobalAdmin ? (
            <p className="mb-2 text-sm text-slate-600 dark:text-slate-400">
              Tenant:{" "}
              <code className="text-xs">
                {tenantNameById.get(editing.tenant_id) ?? editing.tenant_id}
              </code>{" "}
              (fixed at create time)
            </p>
          ) : null}
          <form
            className="space-y-3"
            onSubmit={formEdit.handleSubmit(async (values) => {
              formEdit.clearErrors("root");
              let payload: ReturnType<typeof buildPayload>;
              try {
                payload = buildPayload(values);
              } catch (e) {
                formEdit.setError("root", { message: e instanceof Error ? e.message : "Invalid input" });
                return;
              }
              try {
                await updateM.mutateAsync({ id: editing.id, payload });
                setEditing(null);
              } catch (e) {
                formEdit.setError("root", { message: getErrorMessage(e) });
              }
            })}
            noValidate
          >
            <Input placeholder="Client ID" {...formEdit.register("client_id", { required: true })} />
            <Input placeholder="Primary redirect URI" {...formEdit.register("redirect_urls.0.value", { required: true })} />
            <div className="rounded-md border border-slate-200 p-3 dark:border-slate-800">
              <p className="mb-1 text-xs font-medium text-slate-600 dark:text-slate-400">Token lifetimes (OAuth2 / OIDC)</p>
              <p className="mb-2 text-xs text-slate-500 dark:text-slate-400">{ttlHint}</p>
              <label className="mb-1 block text-xs text-slate-500">Access token TTL (seconds)</label>
              <Input placeholder="default" inputMode="numeric" {...formEdit.register("access_ttl_seconds")} />
              <label className="mb-1 mt-2 block text-xs text-slate-500">Refresh token TTL (seconds)</label>
              <Input placeholder="default" inputMode="numeric" {...formEdit.register("refresh_ttl_seconds")} />
            </div>
            <div>
              <label className="mb-2 block text-xs text-slate-500">{t("clients.authorizationScopes")}</label>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {AUTH_SCOPE_OPTIONS.map((scope) => (
                  <label key={scope.key} className="flex items-center gap-2 text-sm">
                    <input type="checkbox" {...formEdit.register(`scope_flags.${scope.key}`)} />
                    {scope.label}
                  </label>
                ))}
              </div>
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-500">Additional allowed redirect URIs (one per line)</label>
              <textarea
                className="min-h-[88px] w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm outline-none focus:border-slate-500 focus:ring-2 dark:border-slate-700 dark:bg-slate-900"
                rows={4}
                value=""
                readOnly
              />
            </div>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" {...formEdit.register("allow_user_registration")} />
              {t("clients.allowUserRegistration")}
            </label>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Enables the <strong>Register</strong> tab on <code className="text-xs">/embedded-login</code> when embedded login is on
              (email verification required).
            </p>
            <div className="rounded-md border border-slate-200 p-3 dark:border-slate-800">
              <p className="mb-2 text-xs font-medium text-slate-600 dark:text-slate-400">{t("clients.clientTwoFactor")}</p>
              <label className="mb-1 block text-xs text-slate-500">{t("clients.policy")}</label>
              <select
                className="mb-2 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
                {...formEdit.register("mfa_policy")}
              >
                <option value="off">{t("clients.off")}</option>
                <option value="optional">{t("clients.optional")}</option>
                <option value="required">{t("clients.required")}</option>
              </select>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" {...formEdit.register("allow_client_totp_enrollment")} />
                {t("clients.allowAuthenticatorEnrollment")}
              </label>
            </div>
            <div className="rounded-md border border-slate-200 p-3 dark:border-slate-800">
              <p className="mb-2 text-xs font-medium text-slate-600 dark:text-slate-400">{t("clients.embeddedIframeLogin")}</p>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" {...formEdit.register("embedded_login_enabled")} />
                {t("clients.enableEmbeddedLogin")}
              </label>
              <label className="mb-1 mt-2 block text-xs text-slate-500">JWT audience override (optional)</label>
              <Input placeholder="Default: client ID" {...formEdit.register("embedded_token_audience")} />
              <label className="mb-1 mt-2 block text-xs text-slate-500">{t("clients.parentOrigins")}</label>
              <div className="space-y-2">
                {editEmbeddedOrigins.fields.map((f, idx) => (
                  <div key={f.id} className="flex gap-2">
                    <Input placeholder="https://app.example.com" {...formEdit.register(`embedded_parent_origins.${idx}.value`)} />
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() => editEmbeddedOrigins.remove(idx)}
                      disabled={editEmbeddedOrigins.fields.length <= 1}
                    >
                      {tCommon("actions.remove")}
                    </Button>
                  </div>
                ))}
                <Button type="button" variant="outline" onClick={() => editEmbeddedOrigins.append({ value: "" })}>
                  {t("clients.addOrigin")}
                </Button>
              </div>
              <label className="mt-3 flex items-center gap-2 text-sm">
                <input type="checkbox" {...formEdit.register("embedded_protocol_v2")} />
                Embedded protocol v2 (envelope, INIT, THEME_UPDATE)
              </label>
              <label className="mb-1 mt-2 block text-xs text-slate-500">{t("clients.embeddedDefaultLocale")}</label>
              <select
                className="mb-2 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
                {...formEdit.register("embedded_locale")}
              >
                <option value="">{t("clients.embeddedLocaleInherit")}</option>
                {SUPPORTED_LOCALES.map((loc) => (
                  <option key={loc} value={loc}>
                    {tCommon(`language.names.${loc}`)}
                  </option>
                ))}
              </select>
              <label className="mb-2 flex items-center gap-2 text-sm">
                <input type="checkbox" {...formEdit.register("embedded_show_locale_switcher")} />
                {t("clients.embeddedShowLocaleSwitcher")}
              </label>
              <label className="mb-1 mt-2 block text-xs text-slate-500">{t("clients.uiTheme")}</label>
              <textarea
                className="min-h-[100px] w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-xs dark:border-slate-700 dark:bg-slate-900"
                placeholder='{"v":1,"colorScheme":"light"}'
                {...formEdit.register("embedded_ui_theme_json")}
              />
              <EmbeddedEmbedPanel clientId={watchedEditClientId} />
            </div>
            <Button type="submit" className="w-full" disabled={updateM.isPending}>
              {updateM.isPending ? tCommon("actions.processing") : tCommon("actions.save")}
            </Button>
          </form>
        </Modal>
      )}

      {importPreview && (
        <Modal title="Import OAuth clients" onClose={() => setImportPreview(null)}>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            {importPreview.length} client(s) will be created. Existing <code className="text-xs">client_id</code> values
            in this tenant will be rejected (create-only import).
          </p>
          <ul className="mt-3 max-h-48 space-y-1 overflow-y-auto rounded-md border border-slate-200 p-3 font-mono text-xs dark:border-slate-800">
            {importPreview.map((c) => (
              <li key={c.client_id}>{c.client_id}</li>
            ))}
          </ul>
          {importM.isError && (
            <p className="mt-2 text-sm text-red-600 dark:text-red-400">{getErrorMessage(importM.error)}</p>
          )}
          <div className="mt-4 flex justify-end gap-2">
            <Button variant="outline" type="button" onClick={() => setImportPreview(null)}>
              {tCommon("actions.cancel")}
            </Button>
            <Button
              type="button"
              disabled={importM.isPending}
              onClick={async () => {
                try {
                  const result = await importM.mutateAsync(importPreview);
                  setImportPreview(null);
                  setImportResult(result);
                } catch {
                  // error shown above
                }
              }}
            >
              {importM.isPending ? "Importing…" : "Import"}
            </Button>
          </div>
        </Modal>
      )}

      {importResult && (
        <Modal
          title={importResult.errors.length > 0 ? "Import completed with errors" : "Import successful"}
          onClose={() => setImportResult(null)}
        >
          {importResult.created.length > 0 && (
            <div className="space-y-3">
              <p className="text-sm text-slate-600 dark:text-slate-400">
                Created {importResult.created.length} client(s). Save any secrets now — they are not shown again.
              </p>
              {importResult.created.map((c) => (
                <div key={c.id} className="rounded-md border border-slate-200 p-3 text-sm dark:border-slate-800">
                  <p>
                    Client ID: <span className="font-mono">{c.client_id}</span>
                  </p>
                  {c.client_secret && (
                    <>
                      <label className="mb-1 mt-2 block text-xs text-slate-500">Client secret</label>
                      <Input readOnly value={c.client_secret} className="font-mono text-xs" />
                      <Button
                        className="mt-2"
                        variant="outline"
                        type="button"
                        onClick={() => void navigator.clipboard.writeText(c.client_secret ?? "")}
                      >
                        Copy secret
                      </Button>
                    </>
                  )}
                </div>
              ))}
            </div>
          )}
          {importResult.errors.length > 0 && (
            <div className="mt-3">
              <p className="mb-2 text-sm font-medium text-red-600 dark:text-red-400">Errors</p>
              <ul className="space-y-1 text-xs text-red-600 dark:text-red-400">
                {importResult.errors.map((e) => (
                  <li key={`${e.client_id}-${e.error}`}>
                    <span className="font-mono">{e.client_id || "(empty)"}</span>: {e.error}
                  </li>
                ))}
              </ul>
            </div>
          )}
          <div className="mt-4 flex justify-end">
            <Button type="button" onClick={() => setImportResult(null)}>
              {tCommon("actions.close")}
            </Button>
          </div>
        </Modal>
      )}

      {devKeyResult && (
        <Modal title="Dev portal key" onClose={() => setDevKeyResult(null)}>
          <p className="mb-2 text-sm text-amber-700 dark:text-amber-300">{devKeyResult.message}</p>
          <label className="block text-xs font-medium text-slate-500">Key (shown once)</label>
          <Input readOnly value={devKeyResult.key} className="mb-3 font-mono text-xs" />
          <label className="block text-xs font-medium text-slate-500">Dashboard URL</label>
          <Input readOnly value={devKeyResult.dashboard_url} className="font-mono text-xs" />
        </Modal>
      )}

      {deleting && (
        <Modal title={t("clients.deleteTitle")} onClose={() => setDeleting(null)}>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Delete <span className="font-medium">{deleting.client_id}</span>? Applications using it will fail until reconfigured.
          </p>
          {deleteM.isError && <p className="mt-2 text-sm text-red-600">{getErrorMessage(deleteM.error)}</p>}
          <div className="mt-4 flex justify-end gap-2">
            <Button variant="outline" type="button" onClick={() => setDeleting(null)}>
              {tCommon("actions.cancel")}
            </Button>
            <Button
              variant="danger"
              type="button"
              disabled={deleteM.isPending}
              onClick={async () => {
                try {
                  await deleteM.mutateAsync(deleting.id);
                  setDeleting(null);
                } catch {
                  // error shown above
                }
              }}
            >
              {deleteM.isPending ? tCommon("actions.processing") : tCommon("actions.delete")}
            </Button>
          </div>
        </Modal>
      )}
    </div>
  );
}
