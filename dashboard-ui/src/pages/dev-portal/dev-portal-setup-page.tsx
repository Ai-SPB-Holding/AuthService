import { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";

import { createDevPortalClient, fetchDevPortalSession } from "@/features/dev-portal/dev-portal-api";
import {
  isDevPortalPlaceholderSegment,
  isValidDevPortalClientId,
} from "@/features/dev-portal/dev-portal-routes";
import { getErrorMessage } from "@/shared/api/api-error";
import { devPortalEnv } from "@/shared/config/env-dev-portal";
import { Button } from "@/shared/ui/button";
import { Input } from "@/shared/ui/input";
import { InlineError } from "@/shared/ui/status-blocks";

import {
  DevPortalShell,
  devPortalFieldLabelClass,
  devPortalSelectClass,
} from "@/pages/dev-portal/dev-portal-shell";

export function DevPortalSetupPage() {
  const { clientId: routeClientId = "" } = useParams<{ clientId: string }>();
  const navigate = useNavigate();
  const [presetClientId, setPresetClientId] = useState<string | null>(null);
  const [newClientId, setNewClientId] = useState("");
  const [clientType, setClientType] = useState<"public" | "confidential">("public");
  const [redirectUrl, setRedirectUrl] = useState("http://localhost:3000/callback");
  const [scopes, setScopes] = useState("openid profile email");
  const [embeddedLogin, setEmbeddedLogin] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [createdSecret, setCreatedSecret] = useState<string | null>(null);

  const needsClientIdInput =
    isDevPortalPlaceholderSegment(routeClientId) && !presetClientId;
  const effectiveClientId = presetClientId ?? (needsClientIdInput ? newClientId.trim() : routeClientId);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const session = await fetchDevPortalSession();
        if (cancelled) return;
        if (session.client_id?.trim()) {
          setPresetClientId(session.client_id.trim());
        }
      } catch {
        /* gate should have established session; preset optional */
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const id = effectiveClientId;
    if (!isValidDevPortalClientId(id)) {
      setError("client_id must be 6..12 base62 chars (letters and digits only)");
      setBusy(false);
      return;
    }
    try {
      const res = await createDevPortalClient({
        client_id: id,
        client_type: clientType,
        redirect_uri: redirectUrl.trim(),
        redirect_urls: [redirectUrl.trim()],
        scopes: scopes.trim(),
        embedded_login_enabled: embeddedLogin,
        embedded_protocol_v2: embeddedLogin,
        embedded_parent_origins: embeddedLogin
          ? ["http://localhost:7013", "http://127.0.0.1:7013", "http://localhost:8080", "http://127.0.0.1:8080"]
          : [],
      });
      if (res.client_secret) setCreatedSecret(res.client_secret);
      else navigate(`/${id}/edit`, { replace: true });
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  if (createdSecret) {
    return (
      <DevPortalShell
        title="Client created"
        subtitle={
          <p className="text-amber-800 dark:text-amber-200/90">
            Store the client secret below — it is not shown again.
          </p>
        }
      >
        <Input readOnly value={createdSecret} className="font-mono text-xs" />
        <Button type="button" onClick={() => navigate(`/${effectiveClientId}/edit`, { replace: true })}>
          Configure client
        </Button>
      </DevPortalShell>
    );
  }

  return (
    <DevPortalShell
      title="Create OAuth client"
      subtitle={
        <>
          {devPortalEnv.appName}
          {effectiveClientId ? (
            <>
              {" "}
              · client ID{" "}
              <span className="font-mono text-slate-700 dark:text-slate-300">{effectiveClientId}</span>
            </>
          ) : (
            <> · choose a client ID below</>
          )}
        </>
      }
    >
      {error && <InlineError message={error} title="Could not create client" />}
      <form className="space-y-3" onSubmit={onSubmit}>
        <div>
          <label className={devPortalFieldLabelClass}>Client ID</label>
          {needsClientIdInput ? (
            <>
              <Input
                className="mt-1 font-mono"
                value={newClientId}
                onChange={(e) => setNewClientId(e.target.value)}
                placeholder="6–12 letters or digits"
                autoComplete="off"
                spellCheck={false}
              />
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                6–12 alphanumeric characters (base62). This becomes your OAuth <code>client_id</code>.
              </p>
            </>
          ) : (
            <Input readOnly value={effectiveClientId} className="mt-1 font-mono" />
          )}
        </div>
        <div>
          <label className={devPortalFieldLabelClass}>Type</label>
          <select
            className={`mt-1 ${devPortalSelectClass}`}
            value={clientType}
            onChange={(e) => setClientType(e.target.value as "public" | "confidential")}
          >
            <option value="public">public</option>
            <option value="confidential">confidential</option>
          </select>
        </div>
        <div>
          <label className={devPortalFieldLabelClass}>Redirect URL</label>
          <Input className="mt-1" value={redirectUrl} onChange={(e) => setRedirectUrl(e.target.value)} />
        </div>
        <div>
          <label className={devPortalFieldLabelClass}>Scopes</label>
          <Input className="mt-1" value={scopes} onChange={(e) => setScopes(e.target.value)} />
        </div>
        <label className="flex items-center gap-2 text-sm text-slate-800 dark:text-slate-200">
          <input
            type="checkbox"
            checked={embeddedLogin}
            onChange={(e) => setEmbeddedLogin(e.target.checked)}
          />
          Embedded iframe login (enables protocol v2 for THEME_UPDATE)
        </label>
        <Button
          type="submit"
          disabled={busy || (needsClientIdInput && !newClientId.trim())}
          className="w-full"
        >
          {busy ? "Creating…" : "Create client"}
        </Button>
      </form>
    </DevPortalShell>
  );
}
