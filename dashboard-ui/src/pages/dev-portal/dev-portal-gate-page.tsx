import { useEffect, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";

import {
  exchangeDevPortalSession,
  fetchDevPortalSession,
  logoutDevPortal,
} from "@/features/dev-portal/dev-portal-api";
import { devPortalEditPath, devPortalSetupPath } from "@/features/dev-portal/dev-portal-routes";
import { getErrorMessage } from "@/shared/api/api-error";
import { devPortalEnv } from "@/shared/config/env-dev-portal";
import { Button } from "@/shared/ui/button";
import { Input } from "@/shared/ui/input";
import { InlineError } from "@/shared/ui/status-blocks";

import { DevPortalShell, devPortalFieldLabelClass } from "@/pages/dev-portal/dev-portal-shell";

export function DevPortalGatePage() {
  const { clientId = "" } = useParams<{ clientId: string }>();
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const [key, setKey] = useState(searchParams.get("key") ?? "");
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      setBusy(true);
      setError(null);
      try {
        const session = await fetchDevPortalSession();
        if (cancelled) return;
        if (session.can_create_client) {
          navigate(devPortalSetupPath(clientId, session.client_id), { replace: true });
          return;
        }
        navigate(devPortalEditPath(clientId, session.client_id), { replace: true });
      } catch {
        const urlKey = searchParams.get("key");
        if (urlKey) {
          try {
            await exchangeDevPortalSession(urlKey, clientId);
            if (cancelled) return;
            const clean = window.location.pathname;
            window.history.replaceState({}, "", clean);
            const session = await fetchDevPortalSession();
            if (session.can_create_client) {
              navigate(devPortalSetupPath(clientId, session.client_id), { replace: true });
            } else {
              navigate(devPortalEditPath(clientId, session.client_id), { replace: true });
            }
            return;
          } catch (e) {
            if (!cancelled) setError(getErrorMessage(e));
          }
        }
      } finally {
        if (!cancelled) setBusy(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [clientId, navigate, searchParams]);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await exchangeDevPortalSession(key.trim(), clientId);
      const session = await fetchDevPortalSession();
      if (session.can_create_client) {
        navigate(devPortalSetupPath(clientId, session.client_id), { replace: true });
      } else {
        navigate(devPortalEditPath(clientId, session.client_id), { replace: true });
      }
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  if (busy && !error) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-100 p-4 dark:bg-slate-950">
        <p className="text-sm text-slate-600 dark:text-slate-400">Loading…</p>
      </div>
    );
  }

  return (
    <DevPortalShell
      title={devPortalEnv.appName}
      subtitle={
        <>
          Client <span className="font-mono text-slate-700 dark:text-slate-300">{clientId}</span> on{" "}
          {devPortalEnv.devPortalHost}
        </>
      }
      maxWidth="md"
    >
      {error && <InlineError message={error} title="Access denied" />}
      <form className="space-y-3" onSubmit={onSubmit}>
        <div>
          <label className={devPortalFieldLabelClass}>Dev portal key</label>
          <Input
            className="mt-1"
            type="password"
            autoComplete="off"
            value={key}
            onChange={(e) => setKey(e.target.value)}
            placeholder="Paste key from admin"
          />
        </div>
        <Button type="submit" className="w-full" disabled={busy || !key.trim()}>
          {busy ? "Signing in…" : "Continue"}
        </Button>
      </form>
      <Button variant="outline" type="button" className="w-full" onClick={() => logoutDevPortal()}>
        Clear saved session
      </Button>
    </DevPortalShell>
  );
}
