import { useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useFieldArray, useForm } from "react-hook-form";

import {
  fetchDevPortalClient,
  fetchDevPortalSession,
  logoutDevPortal,
  rotateDevPortalClientSecret,
  updateDevPortalClient,
} from "@/features/dev-portal/dev-portal-api";
import type { MfaPolicy } from "@/features/clients/clients-api";
import { getErrorMessage } from "@/shared/api/api-error";
import { devPortalEnv } from "@/shared/config/env-dev-portal";
import type { OAuthClientRow } from "@/shared/types/oauth-client";
import { dedupeRedirectUrls, normalizeEmbeddedParentOrigins } from "@/features/clients/client-export-utils";
import { DevPortalConfigJson } from "@/pages/dev-portal/dev-portal-config-json";
import { DevPortalUsersPanel } from "@/pages/dev-portal/dev-portal-users-panel";
import {
  DevPortalHeader,
  DevPortalScreen,
  devPortalFieldLabelClass,
  devPortalSelectClass,
} from "@/pages/dev-portal/dev-portal-shell";
import { Button } from "@/shared/ui/button";
import { Card } from "@/shared/ui/card";
import { Input } from "@/shared/ui/input";
import { InlineError } from "@/shared/ui/status-blocks";

type EditForm = {
  redirect_urls: { value: string }[];
  scopes: string;
  mfa_policy: MfaPolicy;
  allow_user_registration: boolean;
  embedded_login_enabled: boolean;
  embedded_protocol_v2: boolean;
  embedded_parent_origins: { value: string }[];
};

function clientToForm(row: OAuthClientRow): EditForm {
  const fromAllowed = Array.isArray(row.allowed_redirect_uris)
    ? (row.allowed_redirect_uris as string[])
    : [];
  const uris = dedupeRedirectUrls(
    fromAllowed.length ? fromAllowed : row.redirect_uri ? [row.redirect_uri] : [],
  );
  const origins: string[] = Array.isArray(row.embedded_parent_origins)
    ? (row.embedded_parent_origins as string[])
    : [];
  return {
    redirect_urls: uris.map((u) => ({ value: u })),
    scopes: row.scopes,
    mfa_policy: (row.mfa_policy as MfaPolicy) ?? "off",
    allow_user_registration: row.allow_user_registration ?? false,
    embedded_login_enabled: row.embedded_login_enabled ?? false,
    embedded_protocol_v2: row.embedded_protocol_v2 ?? false,
    embedded_parent_origins: (origins.length ? origins : [""]).map((o) => ({ value: o })),
  };
}

export function DevPortalEditPage() {
  const { clientId = "" } = useParams<{ clientId: string }>();
  const [row, setRow] = useState<OAuthClientRow | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(true);
  const [rotatedSecret, setRotatedSecret] = useState<string | null>(null);
  const [tenantId, setTenantId] = useState<string | null>(null);

  const form = useForm<EditForm>();
  const redirects = useFieldArray({ control: form.control, name: "redirect_urls" });
  const origins = useFieldArray({ control: form.control, name: "embedded_parent_origins" });
  const embeddedOn = form.watch("embedded_login_enabled");

  useEffect(() => {
    let cancelled = false;
    (async () => {
      setBusy(true);
      setLoadError(null);
      try {
        const [session, data] = await Promise.all([
          fetchDevPortalSession(),
          fetchDevPortalClient(clientId),
        ]);
        if (cancelled) return;
        setTenantId(session.tenant_id);
        setRow(data);
        form.reset(clientToForm(data));
      } catch (e) {
        if (!cancelled) setLoadError(getErrorMessage(e));
      } finally {
        if (!cancelled) setBusy(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [clientId, form]);

  const integration = useMemo(() => {
    const base = devPortalEnv.oauthBaseUrl.replace(/\/$/, "");
    return {
      discovery: `${base}/.well-known/openid-configuration`,
      authorize: `${base}/oauth2/authorize`,
      token: `${base}/oauth2/token`,
      embedded: `${base}/embedded-login?client_id=${encodeURIComponent(clientId)}`,
      issuer: devPortalEnv.issuerUrl,
    };
  }, [clientId]);

  async function onSave(values: EditForm) {
    setSaveError(null);
    setSaved(false);
    const redirect_urls = dedupeRedirectUrls(
      values.redirect_urls.map((x) => x.value.trim()).filter(Boolean),
    );
    if (!redirect_urls.length) {
      setSaveError("At least one redirect URL is required.");
      return;
    }
    const embedded_parent_origins = normalizeEmbeddedParentOrigins(
      values.embedded_parent_origins.map((x) => x.value.trim()).filter(Boolean),
    );
    if (values.embedded_login_enabled && !embedded_parent_origins.length) {
      setSaveError("Embedded login requires at least one parent origin.");
      return;
    }
    setBusy(true);
    try {
      await updateDevPortalClient(clientId, {
        redirect_uri: redirect_urls[0],
        redirect_urls,
        scopes: values.scopes.trim(),
        mfa_policy: values.mfa_policy,
        allow_user_registration: values.allow_user_registration,
        embedded_login_enabled: values.embedded_login_enabled,
        embedded_protocol_v2: values.embedded_protocol_v2,
        embedded_parent_origins,
      });
      setSaved(true);
    } catch (e) {
      setSaveError(getErrorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  if (busy && !row) {
    return (
      <DevPortalScreen className="flex items-center justify-center">
        <p className="text-sm text-slate-600 dark:text-slate-400">Loading client…</p>
      </DevPortalScreen>
    );
  }

  if (loadError) {
    return (
      <DevPortalScreen>
        <div className="mx-auto max-w-lg">
          <InlineError message={loadError} title="Could not load client">
            <Link
              to={`/${clientId}`}
              className="mt-3 inline-block text-sm text-slate-700 underline dark:text-slate-300"
            >
              Re-enter key
            </Link>
          </InlineError>
        </div>
      </DevPortalScreen>
    );
  }

  return (
    <DevPortalScreen>
      <div className="mx-auto max-w-3xl space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <DevPortalHeader
          title={devPortalEnv.appName}
          subtitle={<span className="font-mono text-slate-700 dark:text-slate-300">{clientId}</span>}
        />
        <Button variant="outline" type="button" onClick={() => logoutDevPortal()}>
          Sign out
        </Button>
      </div>

      <Card className="space-y-2 p-4 text-sm text-slate-800 dark:text-slate-200">
        <p className="font-medium text-slate-900 dark:text-slate-100">Integration (test against dauth)</p>
        <p>
          <span className="text-slate-500">Issuer (JWT):</span>{" "}
          <code className="text-xs">{integration.issuer}</code>
        </p>
        <p>
          <span className="text-slate-500">Discovery:</span>{" "}
          <code className="break-all text-xs">{integration.discovery}</code>
        </p>
        <p>
          <span className="text-slate-500">Authorize:</span>{" "}
          <code className="break-all text-xs">{integration.authorize}</code>
        </p>
        <p>
          <span className="text-slate-500">Token:</span>{" "}
          <code className="break-all text-xs">{integration.token}</code>
        </p>
        <p>
          <span className="text-slate-500">Embedded login:</span>{" "}
          <code className="break-all text-xs">{integration.embedded}</code>
        </p>
      </Card>

      {tenantId && <DevPortalUsersPanel clientId={clientId} tenantId={tenantId} />}

      {row && (
        <DevPortalConfigJson
          clientId={clientId}
          onImported={(data) => {
            setRow(data);
            form.reset(clientToForm(data));
            setSaved(true);
          }}
        />
      )}

      {row?.client_type === "confidential" && (
        <Card className="flex flex-wrap items-center justify-between gap-2 p-4 text-slate-800 dark:text-slate-200">
          <span className="text-sm">Client secret: {row.client_secret_masked}</span>
          <Button
            variant="outline"
            type="button"
            onClick={async () => {
              try {
                const res = await rotateDevPortalClientSecret(clientId);
                setRotatedSecret(res.client_secret);
              } catch (e) {
                setSaveError(getErrorMessage(e));
              }
            }}
          >
            Rotate secret
          </Button>
        </Card>
      )}

      {rotatedSecret && (
        <Card className="p-4">
          <p className="mb-2 text-sm text-amber-700">New secret (shown once)</p>
          <Input readOnly value={rotatedSecret} className="font-mono text-xs" />
        </Card>
      )}

      {saveError && <InlineError message={saveError} title="Save failed" />}
      {saved && <p className="text-sm text-green-700 dark:text-green-400">Saved.</p>}

      <form className="space-y-4" onSubmit={form.handleSubmit(onSave)}>
        <Card className="space-y-3 p-4 text-slate-800 dark:text-slate-200">
          <p className="font-medium text-slate-900 dark:text-slate-100">Redirect URIs</p>
          {redirects.fields.map((f, i) => (
            <div key={f.id} className="flex flex-col gap-2 sm:flex-row sm:items-center">
              <Input
                className="min-w-0 flex-1"
                {...form.register(`redirect_urls.${i}.value`)}
                placeholder="http://localhost:3000/callback"
              />
              <Button type="button" variant="outline" className="shrink-0" onClick={() => redirects.remove(i)}>
                Remove
              </Button>
            </div>
          ))}
          <Button type="button" variant="outline" onClick={() => redirects.append({ value: "" })}>
            Add redirect
          </Button>
        </Card>

        <Card className="space-y-3 p-4 text-slate-800 dark:text-slate-200">
          <label className={devPortalFieldLabelClass}>Scopes</label>
          <Input {...form.register("scopes")} />
          <label className={devPortalFieldLabelClass}>MFA policy</label>
          <select className={devPortalSelectClass} {...form.register("mfa_policy")}>
            <option value="off">off</option>
            <option value="optional">optional</option>
            <option value="required">required</option>
          </select>
          <label className="flex items-center gap-2 text-sm text-slate-800 dark:text-slate-200">
            <input type="checkbox" {...form.register("allow_user_registration")} />
            Allow user registration
          </label>
          <label className="flex items-center gap-2 text-sm text-slate-800 dark:text-slate-200">
            <input type="checkbox" {...form.register("embedded_login_enabled")} />
            Embedded iframe login
          </label>
          <label className="flex items-center gap-2 text-sm text-slate-800 dark:text-slate-200">
            <input type="checkbox" {...form.register("embedded_protocol_v2")} />
            Embedded protocol v2 (required for THEME_UPDATE / SDK handshake)
          </label>
          {embeddedOn && (
            <div className="space-y-2">
              <p className={devPortalFieldLabelClass}>Parent origins</p>
              {origins.fields.map((f, i) => (
                <Input key={f.id} {...form.register(`embedded_parent_origins.${i}.value`)} placeholder="http://localhost:5173" />
              ))}
              <Button type="button" variant="outline" onClick={() => origins.append({ value: "" })}>
                Add origin
              </Button>
            </div>
          )}
        </Card>

        <Button type="submit" disabled={busy}>
          {busy ? "Saving…" : "Save configuration"}
        </Button>
      </form>
      </div>
    </DevPortalScreen>
  );
}
