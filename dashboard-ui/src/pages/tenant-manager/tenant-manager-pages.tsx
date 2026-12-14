import { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Navigate, useNavigate } from "react-router-dom";

import { loginTenantManager } from "@/features/tenant-manager/tenant-manager-api";
import { getErrorMessage } from "@/shared/api/api-error";
import { Button } from "@/shared/ui/button";
import { Input } from "@/shared/ui/input";
import { InlineError } from "@/shared/ui/status-blocks";
import { LanguageSwitcher } from "@/shared/ui/language-switcher";

import {
  TenantManagerAppShell,
  TenantManagerLoginShell,
  tmFieldLabelClass,
} from "@/pages/tenant-manager/tenant-manager-shell";

export function TenantManagerLoginPage() {
  const { t } = useTranslation("tenantManager");
  const navigate = useNavigate();
  const [tenantId, setTenantId] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await loginTenantManager(tenantId.trim(), email.trim(), password);
      navigate("/users", { replace: true });
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <TenantManagerLoginShell>
      <div className="flex justify-end">
        <LanguageSwitcher />
      </div>
      {error ? <InlineError message={error} /> : null}
      <form className="space-y-4" onSubmit={(e) => void onSubmit(e)}>
        <div>
          <label className={tmFieldLabelClass} htmlFor="tm-tenant-id">
            {t("login.tenantId")}
          </label>
          <Input
            id="tm-tenant-id"
            value={tenantId}
            onChange={(e) => setTenantId(e.target.value)}
            placeholder="00000000-0000-0000-0000-000000000000"
            className="font-mono text-sm"
            required
            autoComplete="off"
          />
        </div>
        <div>
          <label className={tmFieldLabelClass} htmlFor="tm-email">
            {t("login.email")}
          </label>
          <Input
            id="tm-email"
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="you@company.com"
            required
            autoComplete="username"
          />
        </div>
        <div>
          <label className={tmFieldLabelClass} htmlFor="tm-password">
            {t("login.password")}
          </label>
          <Input
            id="tm-password"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="••••••••••"
            required
            autoComplete="current-password"
          />
        </div>
        <Button
          type="submit"
          className="w-full bg-teal-700 hover:bg-teal-600 dark:bg-teal-600 dark:hover:bg-teal-500"
          disabled={busy}
        >
          {busy ? t("login.signingIn") : t("login.signIn")}
        </Button>
      </form>
    </TenantManagerLoginShell>
  );
}

export function TenantManagerGate({ children }: { children: React.ReactNode }) {
  const token =
    typeof sessionStorage !== "undefined"
      ? sessionStorage.getItem("tenant_manager_access_token")
      : null;
  if (!token) return <Navigate to="/login" replace />;
  return <>{children}</>;
}

export function useTenantManagerAuth() {
  const navigate = useNavigate();
  const logout = useCallback(async () => {
    const { logoutTenantManager } = await import("@/features/tenant-manager/tenant-manager-api");
    logoutTenantManager();
    navigate("/login", { replace: true });
  }, [navigate]);
  return { logout };
}

export function TenantManagerShell({ children }: { children: React.ReactNode }) {
  const { logout } = useTenantManagerAuth();
  const [tenantId, setTenantId] = useState<string | null>(null);

  useEffect(() => {
    void (async () => {
      try {
        const { fetchTenantManagerSession } = await import(
          "@/features/tenant-manager/tenant-manager-api"
        );
        const s = await fetchTenantManagerSession();
        setTenantId(s.tenant_id);
      } catch {
        setTenantId(null);
      }
    })();
  }, []);

  return (
    <TenantManagerAppShell tenantId={tenantId} onLogout={() => void logout()}>
      {children}
    </TenantManagerAppShell>
  );
}
