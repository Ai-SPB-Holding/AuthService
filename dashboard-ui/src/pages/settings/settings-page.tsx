import { useMemo, useState } from "react";
import { useForm } from "react-hook-form";
import { useTranslation } from "react-i18next";

import { useServiceSettingsQuery, useUpdateServiceSettings } from "@/features/settings/use-settings-query";
import { useAuthStore } from "@/features/auth/auth-store";
import {
  totpDisableWithSession,
  totpSetupWithSession,
  totpVerifyWithSession,
  type TotpSetupResponse,
} from "@/services/auth/auth-api";
import { getErrorMessage } from "@/shared/api/api-error";
import {
  type AuthenticatorAppId,
  AUTHENTICATOR_APP_OPTIONS,
  getAuthenticatorHelp,
} from "@/shared/lib/authenticator-apps";
import { Button } from "@/shared/ui/button";
import { Card } from "@/shared/ui/card";
import { Input } from "@/shared/ui/input";
import { InlineError } from "@/shared/ui/status-blocks";
import type { SettingsUpdatePayload } from "@/shared/types/settings";

type FormValues = {
  require_login_2fa: boolean;
  client_mfa_enforce: boolean;
  api_domain: string;
  private_key_pem: string;
  public_key_pem: string;
  cookie_secret: string;
  totp_encryption_key_b64: string;
  totp_code: string;
};

export function SettingsPage() {
  const { t } = useTranslation("admin");
  const { t: tCommon } = useTranslation("common");
  const accessLevel = useAuthStore((s) => s.accessLevel);
  const totpEnabled = useAuthStore((s) => s.totpEnabled);
  const setTotpEnabled = useAuthStore((s) => s.setTotpEnabled);
  const canEditGlobals = accessLevel === "admin";
  const canManageOwn2fa = accessLevel === "admin";

  const { data, isLoading, isError, error, refetch } = useServiceSettingsQuery(true);
  const updateMutation = useUpdateServiceSettings();
  const [savedBanner, setSavedBanner] = useState<string | null>(null);

  const [enable2faChecked, setEnable2faChecked] = useState(false);
  const [mfaSetup, setMfaSetup] = useState<TotpSetupResponse | null>(null);
  const [enrollCode, setEnrollCode] = useState("");
  const [disableCode, setDisableCode] = useState("");
  const [mfaBusy, setMfaBusy] = useState(false);
  const [mfaMessage, setMfaMessage] = useState<string | null>(null);
  const [mfaError, setMfaError] = useState<string | null>(null);
  const [authenticatorApp, setAuthenticatorApp] = useState<AuthenticatorAppId>("google");

  const defaults = useMemo<FormValues>(
    () => ({
      require_login_2fa: data?.require_login_2fa ?? false,
      client_mfa_enforce: data?.client_mfa_enforce ?? true,
      api_domain: data?.api_domain ?? "",
      private_key_pem: "",
      public_key_pem: "",
      cookie_secret: "",
      totp_encryption_key_b64: "",
      totp_code: "",
    }),
    [data],
  );

  const form = useForm<FormValues>({ values: defaults });

  function resetEnrollState() {
    setEnable2faChecked(false);
    setMfaSetup(null);
    setEnrollCode("");
    setMfaError(null);
  }

  async function onEnable2faChange(checked: boolean) {
    setMfaError(null);
    setMfaMessage(null);
    if (!checked) {
      resetEnrollState();
      return;
    }
    setEnable2faChecked(true);
    setMfaBusy(true);
    try {
      const setup = await totpSetupWithSession();
      setMfaSetup(setup);
      setEnrollCode("");
    } catch (e) {
      setEnable2faChecked(false);
      setMfaError(getErrorMessage(e));
    } finally {
      setMfaBusy(false);
    }
  }

  async function onConfirmEnroll() {
    const code = enrollCode.trim();
    if (code.length < 6) {
      setMfaError(t("login.enterAuthenticatorCode"));
      return;
    }
    setMfaError(null);
    setMfaBusy(true);
    try {
      await totpVerifyWithSession(code);
      setTotpEnabled(true);
      resetEnrollState();
      setMfaMessage(t("settings.twoFactorEnabled"));
    } catch (e) {
      setMfaError(getErrorMessage(e));
    } finally {
      setMfaBusy(false);
    }
  }

  async function onDisable2fa() {
    const code = disableCode.trim();
    if (code.length < 6) {
      setMfaError(t("settings.disableCodeHint"));
      return;
    }
    setMfaError(null);
    setMfaBusy(true);
    try {
      await totpDisableWithSession(code);
      setTotpEnabled(false);
      setDisableCode("");
      setMfaMessage(t("settings.twoFactorDisabled"));
    } catch (e) {
      setMfaError(getErrorMessage(e));
    } finally {
      setMfaBusy(false);
    }
  }

  async function onSubmit(values: FormValues) {
    setSavedBanner(null);
    const payload: SettingsUpdatePayload = {};

    if (canEditGlobals) {
      if (values.require_login_2fa !== data?.require_login_2fa) {
        payload.require_login_2fa = values.require_login_2fa;
      }
      if (values.client_mfa_enforce !== data?.client_mfa_enforce) {
        payload.client_mfa_enforce = values.client_mfa_enforce;
      }
    }

    const apiTrim = values.api_domain.trim();
    if (apiTrim && apiTrim !== (data?.api_domain ?? "")) {
      payload.api_domain = apiTrim;
    }
    if (values.private_key_pem.trim()) {
      payload.private_key_pem = values.private_key_pem.trim();
    }
    if (values.public_key_pem.trim()) {
      payload.public_key_pem = values.public_key_pem.trim();
    }
    if (values.cookie_secret.trim()) {
      payload.cookie_secret = values.cookie_secret.trim();
    }
    if (values.totp_encryption_key_b64.trim()) {
      payload.totp_encryption_key_b64 = values.totp_encryption_key_b64.trim();
    }

    const sensitive =
      !!payload.api_domain ||
      !!payload.private_key_pem ||
      !!payload.public_key_pem ||
      !!payload.cookie_secret ||
      !!payload.totp_encryption_key_b64;
    if (sensitive && values.totp_code.trim()) {
      payload.totp_code = values.totp_code.trim();
    }

    try {
      const res = await updateMutation.mutateAsync(payload);
      form.reset({
        ...values,
        private_key_pem: "",
        public_key_pem: "",
        cookie_secret: "",
        totp_encryption_key_b64: "",
        totp_code: "",
      });
      if (res.restart_required) {
        setSavedBanner("Saved. Restart the auth-service process to apply `.env` changes.");
      } else {
        setSavedBanner(t("settings.changesSaved"));
      }
      await refetch();
    } catch (e) {
      form.setError("root", { message: getErrorMessage(e) });
    }
  }

  const showSensitiveTotpField = totpEnabled || Boolean(data?.require_login_2fa);

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div>
        <h2 className="text-lg font-semibold">{t("settings.serviceSettings")}</h2>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          Updates are written to <code className="text-xs">{data?.env_file_path ?? ".env"}</code>. Sensitive field changes may require a
          Google Authenticator code when 2FA is enabled.
        </p>
        {!canEditGlobals && (
          <p className="mt-2 text-sm text-amber-800 dark:text-amber-200/90">
            You are connected as an OAuth client delegate: only security-related keys below are available; policy toggles are restricted to
            admins.
          </p>
        )}
      </div>

      {isError && (
        <InlineError title={t("settings.loadError")} message={getErrorMessage(error)}>
          <Button className="mt-3" type="button" variant="outline" onClick={() => void refetch()}>
            {tCommon("actions.retry")}
          </Button>
        </InlineError>
      )}

      {isLoading && !isError && (
        <p className="text-sm text-slate-500" role="status">
          {t("settings.loading")}
        </p>
      )}

      {savedBanner && (
        <div
          className="rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-sm text-emerald-900 dark:border-emerald-900/50 dark:bg-emerald-950/40 dark:text-emerald-100"
          role="status"
        >
          {savedBanner}
        </div>
      )}

      {mfaMessage && (
        <div
          className="rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-sm text-emerald-900 dark:border-emerald-900/50 dark:bg-emerald-950/40 dark:text-emerald-100"
          role="status"
        >
          {mfaMessage}
        </div>
      )}

      {!isError && data && canManageOwn2fa && (
        <Card className="space-y-4 p-4">
          <h3 className="text-sm font-medium">{t("settings.twoFactor")}</h3>

          {mfaError && (
            <p className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800 dark:border-red-900/50 dark:bg-red-950/40 dark:text-red-200" role="alert">
              {mfaError}
            </p>
          )}

          {!totpEnabled && (
            <>
              <div className="flex items-center gap-2 text-sm">
                <input
                  id="enable-dashboard-2fa"
                  type="checkbox"
                  className="rounded border-slate-300"
                  checked={enable2faChecked}
                  disabled={mfaBusy}
                  onChange={(e) => void onEnable2faChange(e.target.checked)}
                />
                <label htmlFor="enable-dashboard-2fa" className="cursor-pointer">
                  {t("settings.enableTwoFactor")}
                </label>
              </div>
              <p className="text-xs text-slate-500">
                Scan the QR code or enter the secret in your authenticator app, then confirm with a 6-digit code.
                Use that same authenticator entry when signing in (do not scan a new QR until you finish confirming).
              </p>

              {enable2faChecked && mfaSetup && (
                <div className="space-y-3 rounded-md border border-amber-200 bg-amber-50/80 p-4 dark:border-amber-900/50 dark:bg-amber-950/30">
                  <label className="block text-xs font-medium text-amber-950 dark:text-amber-100" htmlFor="settings-enroll-app">
                    {t("login.authenticatorApp")}
                  </label>
                  <select
                    id="settings-enroll-app"
                    className="w-full rounded-md border border-amber-200 bg-white px-2 py-1.5 text-sm text-slate-900 dark:border-amber-800/60 dark:bg-amber-950/40 dark:text-amber-50"
                    value={authenticatorApp}
                    onChange={(e) => setAuthenticatorApp(e.target.value as AuthenticatorAppId)}
                  >
                    {AUTHENTICATOR_APP_OPTIONS.map((o) => (
                      <option key={o.id} value={o.id}>
                        {o.label}
                      </option>
                    ))}
                  </select>
                  <p className="text-xs text-amber-900/90 dark:text-amber-200/80">{getAuthenticatorHelp(authenticatorApp)}</p>

                  {mfaSetup.qr_svg_base64 && (
                    <img
                      src={`data:image/svg+xml;base64,${mfaSetup.qr_svg_base64}`}
                      alt={t("login.qrSetupAlt")}
                      className="mx-auto h-48 w-48 rounded-md border border-slate-200 bg-white p-2 dark:border-slate-700"
                    />
                  )}

                  <p className="font-mono break-all text-xs text-slate-700 dark:text-slate-300">{mfaSetup.otpauth_url}</p>
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    <span className="text-slate-500">{t("login.secret")}: </span>
                    {mfaSetup.secret_base32}
                  </p>

                  <Input
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    placeholder="6-digit code"
                    value={enrollCode}
                    onChange={(e) => setEnrollCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                    aria-label={t("login.authenticatorCode")}
                  />

                  <div className="flex flex-wrap gap-2">
                    <Button type="button" disabled={mfaBusy || enrollCode.length < 6} onClick={() => void onConfirmEnroll()}>
                      {mfaBusy ? "…" : t("settings.confirmEnable")}
                    </Button>
                    <Button type="button" variant="outline" disabled={mfaBusy} onClick={resetEnrollState}>
                      {tCommon("actions.cancel")}
                    </Button>
                  </div>
                </div>
              )}

              {enable2faChecked && mfaBusy && !mfaSetup && (
                <p className="text-xs text-slate-500" role="status">
                  Preparing authenticator setup…
                </p>
              )}
            </>
          )}

          {totpEnabled && (
            <>
              <p className="rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-sm text-emerald-900 dark:border-emerald-900/50 dark:bg-emerald-950/40 dark:text-emerald-100">
                {t("settings.twoFactorEnabled")}
              </p>

              <div className="space-y-2 border-t border-slate-200 pt-4 dark:border-slate-700">
                <p className="text-xs font-medium text-slate-600 dark:text-slate-400">{t("settings.disableTwoFactor")}</p>
                <p className="text-xs text-slate-500">Enter your current authenticator code to turn off two-factor authentication.</p>
                <Input
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  placeholder="6-digit code"
                  value={disableCode}
                  onChange={(e) => setDisableCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                  aria-label="Authenticator code to disable 2FA"
                />
                <Button
                  type="button"
                  variant="outline"
                  disabled={mfaBusy || disableCode.length < 6}
                  onClick={() => void onDisable2fa()}
                >
                  {mfaBusy ? "…" : t("settings.disableTwoFactor")}
                </Button>
              </div>
            </>
          )}
        </Card>
      )}

      {!isError && data && (
        <form className="space-y-6" onSubmit={form.handleSubmit(onSubmit)} noValidate>
          {form.formState.errors.root?.message && (
            <p className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800 dark:border-red-900/50 dark:bg-red-950/40 dark:text-red-200" role="alert">
              {form.formState.errors.root.message}
            </p>
          )}

          <Card className="space-y-4 p-4">
            <h3 className="text-sm font-medium">{t("settings.policy")}</h3>
            <label className="flex cursor-pointer items-center gap-2 text-sm">
              <input type="checkbox" disabled={!canEditGlobals} className="rounded border-slate-300" {...form.register("require_login_2fa")} />
              Require TOTP (Google Authenticator) for every password login <span className="text-slate-500">(AUTH__REQUIRE_LOGIN_2FA)</span>
            </label>
            <label className="flex cursor-pointer items-center gap-2 text-sm">
              <input type="checkbox" disabled={!canEditGlobals} className="rounded border-slate-300" {...form.register("client_mfa_enforce")} />
              Enforce per-client MFA policy on login / token / authorize <span className="text-slate-500">(OIDC__CLIENT_MFA_ENFORCE)</span>
            </label>
          </Card>

          <Card className="space-y-4 p-4">
            <h3 className="text-sm font-medium">{t("settings.publicIssuer")}</h3>
            <Input placeholder="https://auth.example.com" {...form.register("api_domain")} />
            <p className="text-xs text-slate-500">Mapped to SERVER__ISSUER in `.env`. Current: {data.api_domain}</p>
          </Card>

          <Card className="space-y-4 p-4">
            <h3 className="text-sm font-medium">{t("settings.jwtKeys")}</h3>
            <p className="text-xs text-slate-500">
              Leave blank to keep existing file values. Set: private {data.jwt_private_key_pem_set ? "yes" : "no"}, public{" "}
              {data.jwt_public_key_pem_set ? "yes" : "no"}
            </p>
            <textarea
              className="border-input bg-background ring-offset-background placeholder:text-muted-foreground focus-visible:ring-ring flex min-h-[120px] w-full rounded-md border px-3 py-2 text-sm focus-visible:ring-2 focus-visible:ring-offset-2 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-50"
              placeholder="-----BEGIN PRIVATE KEY----- ..."
              {...form.register("private_key_pem")}
            />
            <textarea
              className="border-input bg-background ring-offset-background placeholder:text-muted-foreground focus-visible:ring-ring flex min-h-[120px] w-full rounded-md border px-3 py-2 text-sm focus-visible:ring-2 focus-visible:ring-offset-2 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-50"
              placeholder="-----BEGIN PUBLIC KEY----- ..."
              {...form.register("public_key_pem")}
            />
          </Card>

          <Card className="space-y-4 p-4">
            <h3 className="text-sm font-medium">{t("settings.secrets")}</h3>
            <p className="text-xs text-slate-500">
              Cookie secret set: {data.cookie_secret_set ? "yes" : "no"} · TOTP encryption key set: {data.totp_encryption_key_b64_set ? "yes" : "no"}
            </p>
            <Input type="password" autoComplete="off" placeholder="New AUTH__COOKIE_SECRET (min 16 chars)" {...form.register("cookie_secret")} />
            <Input type="password" autoComplete="off" placeholder="New TOTP__ENCRYPTION_KEY_B64 (32-byte key, base64)" {...form.register("totp_encryption_key_b64")} />
          </Card>

          {showSensitiveTotpField && (
            <Card className="space-y-4 p-4">
              <h3 className="text-sm font-medium">Authenticator code (sensitive changes)</h3>
              <p className="text-xs text-slate-500">
                When 2FA is required, enter your current TOTP code before saving issuer, keys, cookie secret, or TOTP encryption key.
              </p>
              <Input inputMode="numeric" autoComplete="one-time-code" placeholder="6-digit code" {...form.register("totp_code")} />
            </Card>
          )}

          <div className="flex gap-2">
            <Button type="submit" disabled={updateMutation.isPending}>
              {updateMutation.isPending ? tCommon("actions.processing") : tCommon("actions.save")}
            </Button>
            <Button type="button" variant="outline" onClick={() => void refetch()}>
              {tCommon("actions.refresh")}
            </Button>
          </div>
        </form>
      )}
    </div>
  );
}
