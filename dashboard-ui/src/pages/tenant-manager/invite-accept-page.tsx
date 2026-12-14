import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { useParams } from "react-router-dom";

import {
  acceptInvite,
  fetchInviteByToken,
  sendInviteEmailCode,
  verifyInviteEmailCode,
  type InvitePublicView,
} from "@/features/tenant-manager/tenant-manager-api";
import { getErrorMessage } from "@/shared/api/api-error";
import {
  DEFAULT_PASSWORD_POLICY,
  normalizePasswordPolicy,
  passwordMeetsPolicy,
  passwordPolicyChecks,
} from "@/shared/lib/password-policy";
import { tmFieldLabelClass } from "@/pages/tenant-manager/tenant-manager-shell";
import { Button } from "@/shared/ui/button";
import { Card } from "@/shared/ui/card";
import { Input } from "@/shared/ui/input";
import { InlineError, ListSkeleton } from "@/shared/ui/status-blocks";

export function InviteAcceptPage() {
  const { t } = useTranslation("tenantManager");
  const { token = "" } = useParams<{ token: string }>();
  const [invite, setInvite] = useState<InvitePublicView | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [passwordConfirm, setPasswordConfirm] = useState("");
  const [profileData, setProfileData] = useState<Record<string, string>>({});
  const [emailVerified, setEmailVerified] = useState(false);
  const [resendIn, setResendIn] = useState(0);

  const load = useCallback(async () => {
    if (!token) return;
    setError(null);
    setLoading(true);
    try {
      const data = await fetchInviteByToken(token);
      setInvite(data);
      if (data.email) setEmail(data.email);
      if (!data.requires_email_verification) setEmailVerified(true);
    } catch (e) {
      setError(getErrorMessage(e));
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (resendIn <= 0) return;
    const t = window.setTimeout(() => setResendIn((s) => s - 1), 1000);
    return () => window.clearTimeout(t);
  }, [resendIn]);

  const policy = useMemo(
    () => normalizePasswordPolicy(invite?.password_policy ?? DEFAULT_PASSWORD_POLICY),
    [invite?.password_policy],
  );
  const policyChecks = useMemo(
    () => passwordPolicyChecks(password, policy, t),
    [password, policy, t],
  );
  const passwordOk = passwordMeetsPolicy(password, policy, t);
  const passwordsMatch = password.length > 0 && password === passwordConfirm;
  const usernameForSave = email.trim();
  const userFillFields = invite?.user_fill_fields ?? [];
  const userProfileReady = userFillFields.every((field) => {
    if (!field.required) return true;
    return Boolean((profileData[field.key] ?? "").trim());
  });
  const managerDisplayFields = useMemo(() => {
    if (!invite) return [];
    return invite.profile_fields.filter((field) => {
      if (!field.manager_fills) return false;
      const val = invite.profile_data[field.key];
      return typeof val === "string" && val.trim().length > 0;
    });
  }, [invite]);

  async function onSendCode() {
    if (!token) return;
    setBusy(true);
    setError(null);
    try {
      const res = await sendInviteEmailCode(token, email.trim());
      setResendIn(res.resend_after_seconds ?? 60);
      setEmailVerified(false);
    } catch (e) {
      setError(getErrorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  async function onVerifyCode() {
    if (!token) return;
    setBusy(true);
    setError(null);
    try {
      await verifyInviteEmailCode(token, email.trim(), code.trim());
      setEmailVerified(true);
    } catch (e) {
      setError(getErrorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  async function onAccept(e: React.FormEvent) {
    e.preventDefault();
    if (!token || !invite) return;
    if (invite.requires_password_input && !passwordOk) {
      setError(t("invite.passwordPolicyFail"));
      return;
    }
    if (invite.requires_password_input && !passwordsMatch) {
      setError(t("invite.passwordsNotMatch"));
      return;
    }
    if (invite.requires_email_verification && !emailVerified) {
      setError(t("invite.verifyEmailFirst"));
      return;
    }
    if (!userProfileReady) {
      setError(t("invite.fillProfile"));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const payload: {
        email?: string;
        password?: string;
        profile_data?: Record<string, string>;
      } = {};
      if (invite.requires_email_input) payload.email = email.trim();
      if (invite.requires_password_input) payload.password = password;
      if (userFillFields.length > 0) {
        payload.profile_data = Object.fromEntries(
          userFillFields.map((f) => [f.key, (profileData[f.key] ?? "").trim()]),
        );
      }
      const res = await acceptInvite(token, payload);
      // Give the browser a tick to capture credentials before navigation.
      window.setTimeout(() => {
        window.location.href = res.redirect_to;
      }, 50);
    } catch (err) {
      setError(getErrorMessage(err));
      setBusy(false);
    }
  }

  if (loading) return <ListSkeleton rows={5} />;

  if (!invite) {
    return (
      <div className="mx-auto max-w-lg px-4 py-10">
        <InlineError message={error ?? t("invite.notFound")} />
      </div>
    );
  }

  const fullName = invite.profile_display;
  const showUsernameField =
    invite.requires_password_input || invite.requires_email_input || Boolean(invite.email);
  const usernameReadOnly = !invite.requires_email_input;

  return (
    <div className="mx-auto max-w-lg space-y-6 px-4 py-8 sm:py-10">
      <div>
        <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
          {t("invite.title")}
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          {fullName ? t("invite.invitedAs", { name: fullName }) : t("invite.invitedGeneric")}
          {invite.requires_password_input
            ? t("invite.passwordHint")
            : ""}
        </p>
      </div>

      {error ? <InlineError message={error} /> : null}

      <Card className="space-y-4 border-teal-100/80 p-5 dark:border-teal-900/30">
        <div className="rounded-md bg-slate-50 p-3 text-sm dark:bg-slate-900/60">
          {managerDisplayFields.length > 0 ? (
            <dl className="space-y-1">
              {managerDisplayFields.map((field) => {
                const val = invite.profile_data[field.key];
                return (
                  <div key={field.key} className="flex gap-2">
                    <dt className="text-slate-500 dark:text-slate-400">{field.label}:</dt>
                    <dd className="font-medium text-slate-800 dark:text-slate-200">
                      {typeof val === "string" ? val : ""}
                    </dd>
                  </div>
                );
              })}
            </dl>
          ) : fullName ? (
            <p className="font-medium text-slate-800 dark:text-slate-200">{fullName}</p>
          ) : null}
          {invite.email ? (
            <p className="mt-1 text-slate-600 dark:text-slate-400">
              {t("invite.emailLabel")}:{" "}
              <span className="font-medium text-slate-800 dark:text-slate-200">{invite.email}</span>
            </p>
          ) : null}
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {t("invite.serviceValidUntil", {
              client: invite.target_client_id,
              date: new Date(invite.expires_at).toLocaleString(),
            })}
          </p>
        </div>

        <form
          className="space-y-4"
          autoComplete="on"
          method="post"
          onSubmit={(e) => void onAccept(e)}
        >
          {userFillFields.length > 0 ? (
            <div className="space-y-3">
              <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
                {t("invite.profileDetails")}
              </p>
              <div className="grid gap-3 sm:grid-cols-2">
                {userFillFields.map((field) => (
                  <div key={field.key} className={userFillFields.length === 1 ? "sm:col-span-2" : undefined}>
                    <label className={tmFieldLabelClass} htmlFor={`invite-profile-${field.key}`}>
                      {field.label}
                      {field.required ? " *" : ""}
                    </label>
                    <Input
                      id={`invite-profile-${field.key}`}
                      name={`profile_${field.key}`}
                      value={profileData[field.key] ?? ""}
                      onChange={(e) =>
                        setProfileData((prev) => ({ ...prev, [field.key]: e.target.value }))
                      }
                      required={field.required}
                      autoComplete="off"
                    />
                  </div>
                ))}
              </div>
            </div>
          ) : null}
          {showUsernameField ? (
            <div>
              <label className={tmFieldLabelClass} htmlFor="invite-username">
                {t("invite.emailLabel")}
              </label>
              <Input
                id="invite-username"
                name="username"
                type="email"
                value={usernameForSave}
                onChange={(e) => {
                  if (usernameReadOnly) return;
                  setEmail(e.target.value);
                  setEmailVerified(false);
                }}
                readOnly={usernameReadOnly}
                required={invite.requires_email_input || invite.requires_password_input}
                autoComplete="username"
                autoCapitalize="none"
                spellCheck={false}
                disabled={invite.requires_email_input && emailVerified}
              />
            </div>
          ) : null}

          {invite.requires_email_input && !emailVerified ? (
            <div className="space-y-3">
              <div>
                <label className={tmFieldLabelClass} htmlFor="invite-code">
                  {t("invite.verificationCode")}
                </label>
                <Input
                  id="invite-code"
                  name="one-time-code"
                  inputMode="numeric"
                  maxLength={6}
                  value={code}
                  onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
                  placeholder={t("invite.codePlaceholder")}
                  autoComplete="one-time-code"
                />
              </div>
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  variant="outline"
                  disabled={busy || resendIn > 0 || !email.trim()}
                  onClick={() => void onSendCode()}
                >
                  {resendIn > 0
                    ? t("invite.resendIn", { seconds: resendIn })
                    : t("invite.sendCode")}
                </Button>
                <Button
                  type="button"
                  disabled={busy || code.length !== 6}
                  onClick={() => void onVerifyCode()}
                >
                  {t("invite.verifyEmail")}
                </Button>
              </div>
            </div>
          ) : null}

          {invite.requires_email_input && emailVerified ? (
            <p className="text-sm text-teal-700 dark:text-teal-300">
              {t("invite.emailVerified")}
            </p>
          ) : null}

          {invite.requires_password_input ? (
            <div className="space-y-3">
              <ul className="space-y-1 rounded-md border border-slate-200 bg-slate-50/80 px-3 py-2 text-xs dark:border-slate-700 dark:bg-slate-950/40">
                {policyChecks.map((check) => (
                  <li
                    key={check.id}
                    className={
                      check.ok
                        ? "text-teal-700 dark:text-teal-300"
                        : "text-slate-500 dark:text-slate-400"
                    }
                  >
                    {check.ok ? "✓" : "○"} {check.label}
                  </li>
                ))}
              </ul>

              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label className={tmFieldLabelClass} htmlFor="invite-password">
                    {t("invite.newPassword")}
                  </label>
                  <Input
                    id="invite-password"
                    name="new-password"
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    minLength={policy.min_length}
                    required
                    autoComplete="new-password"
                  />
                </div>
                <div>
                  <label className={tmFieldLabelClass} htmlFor="invite-password2">
                    {t("invite.confirmPassword")}
                  </label>
                  <Input
                    id="invite-password2"
                    name="new-password-confirm"
                    type="password"
                    value={passwordConfirm}
                    onChange={(e) => setPasswordConfirm(e.target.value)}
                    minLength={policy.min_length}
                    required
                    autoComplete="new-password"
                  />
                  {passwordConfirm && !passwordsMatch ? (
                    <p className="mt-1 text-xs text-amber-700 dark:text-amber-400">
                      {t("invite.passwordsMismatch")}
                    </p>
                  ) : null}
                </div>
              </div>
            </div>
          ) : (
            <p className="text-sm text-slate-600 dark:text-slate-400">
              {t("invite.managerSetPassword")}
            </p>
          )}

          <Button
            type="submit"
            disabled={
              busy ||
              (invite.requires_email_verification && !emailVerified) ||
              (invite.requires_password_input && (!passwordOk || !passwordsMatch)) ||
              !userProfileReady
            }
            className="w-full bg-teal-700 hover:bg-teal-600 dark:bg-teal-600 dark:hover:bg-teal-500"
          >
            {busy ? t("invite.processing") : t("invite.saveAndContinue")}
          </Button>
        </form>
      </Card>
    </div>
  );
}
