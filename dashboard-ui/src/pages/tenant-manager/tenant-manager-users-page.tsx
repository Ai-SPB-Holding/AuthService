import { useCallback, useEffect, useMemo, useState } from "react";
import { Copy, Link2, Lock, LockOpen, Plus, RefreshCw, Search, Trash2, UserPlus, X } from "lucide-react";
import { useTranslation } from "react-i18next";

import {
  cancelAllTenantManagerInvites,
  cancelTenantManagerInvite,
  createTenantManagerInvite,
  deleteTenantManagerUser,
  fetchTenantManagerSettings,
  listTenantManagerInvites,
  listTenantManagerUsers,
  patchTenantManagerUser,
  type CreateInvitePayload,
  type InviteListRow,
  type TenantManagerSettings,
  type TenantManagerUser,
} from "@/features/tenant-manager/tenant-manager-api";
import { getErrorMessage } from "@/shared/api/api-error";
import {
  generatePassword,
  type PasswordStrength,
} from "@/shared/lib/password-generator";
import {
  DEFAULT_PASSWORD_POLICY,
  passwordPolicySummary,
  type PasswordPolicy,
} from "@/shared/lib/password-policy";
import {
  TenantManagerSection,
  TenantManagerStat,
  UserStatusBadge,
  tmFieldLabelClass,
  userInitials,
} from "@/pages/tenant-manager/tenant-manager-shell";
import { Button } from "@/shared/ui/button";
import { Card } from "@/shared/ui/card";
import { Input } from "@/shared/ui/input";
import { EmptyState, InlineError, ListSkeleton } from "@/shared/ui/status-blocks";

import {
  managerFillFields,
  profileDisplayName,
  type UserProfileFieldDef,
} from "@/shared/types/user-profile";

type EmailMode = CreateInvitePayload["email_mode"];
type PasswordMode = CreateInvitePayload["password_mode"];

function displayName(u: TenantManagerUser, schema: UserProfileFieldDef[]): string {
  const label = profileDisplayName(schema, u.profile_data ?? undefined);
  return label || u.email;
}

export function TenantManagerUsersPage() {
  const { t } = useTranslation("tenantManager");
  const [users, setUsers] = useState<TenantManagerUser[]>([]);
  const [invites, setInvites] = useState<InviteListRow[]>([]);
  const [settings, setSettings] = useState<TenantManagerSettings | null>(null);
  const [search, setSearch] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [showCreate, setShowCreate] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [inviteUrl, setInviteUrl] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const [profileData, setProfileData] = useState<Record<string, string>>({});
  const [emailMode, setEmailMode] = useState<EmailMode>("corporate");
  const [emailLocal, setEmailLocal] = useState("");
  const [explicitEmail, setExplicitEmail] = useState("");
  const [passwordMode, setPasswordMode] = useState<PasswordMode>("manager_set");
  const [password, setPassword] = useState("");
  const [passwordStrength, setPasswordStrength] = useState<PasswordStrength>("medium");
  const [passwordPolicy, setPasswordPolicy] = useState<PasswordPolicy>(DEFAULT_PASSWORD_POLICY);
  const [targetClientId, setTargetClientId] = useState("");

  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedSearch(search.trim()), 300);
    return () => window.clearTimeout(t);
  }, [search]);

  const reload = useCallback(async () => {
    setError(null);
    setLoading(true);
    try {
      const [userRows, inviteRows, settingsRow] = await Promise.all([
        listTenantManagerUsers(debouncedSearch || undefined),
        listTenantManagerInvites(),
        fetchTenantManagerSettings(),
      ]);
      setUsers(userRows);
      setInvites(inviteRows);
      setSettings(settingsRow);
      if (!targetClientId && settingsRow.clients[0]?.client_id) {
        setTargetClientId(settingsRow.clients[0].client_id);
      }
    } catch (e) {
      setError(getErrorMessage(e));
    } finally {
      setLoading(false);
    }
  }, [debouncedSearch, targetClientId]);

  useEffect(() => {
    void reload();
  }, [reload]);

  const stats = useMemo(() => {
    const active = users.filter((u) => u.is_active && !u.is_locked).length;
    const verified = users.filter((u) => u.email_verified).length;
    return { total: users.length, active, verified, pendingInvites: invites.length };
  }, [users, invites.length]);

  const corporateDomain = settings?.corporate_mail_domain ?? null;
  const profileSchema = settings?.user_profile_schema ?? [];
  const managerFields = useMemo(() => managerFillFields(profileSchema), [profileSchema]);
  const previewEmail =
    emailMode === "corporate" && corporateDomain && emailLocal.trim()
      ? `${emailLocal.trim().toLowerCase()}@${corporateDomain}`
      : emailMode === "explicit"
        ? explicitEmail.trim().toLowerCase()
        : null;

  function resetInviteForm() {
    setProfileData({});
    setEmailLocal("");
    setExplicitEmail("");
    setPassword("");
    setPasswordPolicy(DEFAULT_PASSWORD_POLICY);
  }

  async function onGenerateInvite(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setInviteUrl(null);
    try {
      const payload: CreateInvitePayload = {
        profile_data: Object.fromEntries(
          managerFields.map((f) => [f.key, (profileData[f.key] ?? "").trim()]),
        ),
        email_mode: emailMode,
        password_mode: passwordMode,
        target_client_id: targetClientId,
      };
      if (emailMode === "corporate") {
        payload.email_local = emailLocal.trim().toLowerCase();
      } else if (emailMode === "explicit") {
        payload.email = explicitEmail.trim().toLowerCase();
      }
      if (passwordMode === "manager_set") {
        payload.password = password;
      }
      if (passwordMode === "user_provided") {
        payload.password_policy = passwordPolicy;
      }
      const res = await createTenantManagerInvite(payload);
      setInviteUrl(res.invite_url);
      resetInviteForm();
      setShowCreate(false);
      await reload();
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function onDelete(user: TenantManagerUser) {
    if (!window.confirm(t("users.removeConfirm", { name: displayName(user, profileSchema) }))) return;
    setBusy(true);
    setError(null);
    try {
      await deleteTenantManagerUser(user.id);
      await reload();
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function onToggleLock(user: TenantManagerUser) {
    const nextLocked = !user.is_locked;
    const confirmKey = nextLocked ? "users.lockConfirm" : "users.unlockConfirm";
    if (!window.confirm(t(confirmKey, { name: displayName(user, profileSchema) }))) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await patchTenantManagerUser(user.id, { is_locked: nextLocked });
      await reload();
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function onCancelInvite(inv: InviteListRow) {
    const label = inv.profile_display || inv.email || inv.id;
    if (!window.confirm(t("users.cancelInviteConfirm", { label }))) return;
    setBusy(true);
    setError(null);
    try {
      await cancelTenantManagerInvite(inv.id);
      await reload();
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function onCancelAllInvites() {
    if (!window.confirm(t("users.cancelAllConfirm", { count: invites.length }))) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await cancelAllTenantManagerInvites();
      await reload();
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function copyInviteUrl(url: string) {
    try {
      await navigator.clipboard.writeText(url);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div className="space-y-6">
      <TenantManagerSection
        title={t("users.title")}
        description={t("users.description")}
      />

      <div className="grid gap-3 sm:grid-cols-4">
        <TenantManagerStat label={t("users.total")} value={stats.total} />
        <TenantManagerStat label={t("users.active")} value={stats.active} hint={t("users.activeHint")} />
        <TenantManagerStat label={t("users.verified")} value={stats.verified} hint={t("users.verifiedHint")} />
        <TenantManagerStat label={t("users.pendingInvites")} value={stats.pendingInvites} />
      </div>

      {error ? <InlineError message={error} /> : null}

      {inviteUrl ? (
        <Card className="space-y-3 border-teal-200/80 bg-teal-50/50 p-4 dark:border-teal-900/40 dark:bg-teal-950/20">
          <p className="text-sm font-medium text-teal-900 dark:text-teal-100">{t("users.inviteReady")}</p>
          <p className="break-all font-mono text-xs text-slate-700 dark:text-slate-300">{inviteUrl}</p>
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="outline" onClick={() => void copyInviteUrl(inviteUrl)}>
              <Copy size={16} className="mr-1.5" aria-hidden />
              {copied ? t("common:actions.copied") : t("users.copyLink")}
            </Button>
            <Button type="button" variant="ghost" onClick={() => setInviteUrl(null)}>
              {t("users.dismiss")}
            </Button>
          </div>
        </Card>
      ) : null}

      <Card className="space-y-4 border-teal-100/80 p-4 dark:border-teal-900/30 sm:p-5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[200px] flex-1">
            <Search
              size={16}
              className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-400"
              aria-hidden
            />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t("users.searchPlaceholder")}
              className="pl-9"
              aria-label={t("users.searchPlaceholder")}
            />
          </div>
          <Button type="button" variant="outline" disabled={loading} onClick={() => void reload()}>
            <RefreshCw size={16} className={loading ? "animate-spin" : ""} aria-hidden />
            <span className="ml-1.5 hidden sm:inline">{t("users.refresh")}</span>
          </Button>
          <Button
            type="button"
            className="gap-1.5 bg-teal-700 hover:bg-teal-600 dark:bg-teal-600 dark:hover:bg-teal-500"
            onClick={() => setShowCreate((v) => !v)}
          >
            {showCreate ? <Plus size={16} className="rotate-45" /> : <UserPlus size={16} />}
            {showCreate ? t("users.cancelInviteForm") : t("users.inviteUser")}
          </Button>
        </div>

        {showCreate ? (
          <form
            className="rounded-lg border border-dashed border-teal-200/80 bg-teal-50/40 p-4 dark:border-teal-800/50 dark:bg-teal-950/20"
            onSubmit={(e) => void onGenerateInvite(e)}
          >
            <p className="mb-3 text-sm font-medium text-slate-800 dark:text-slate-200">
              {t("users.newInvitation")}
            </p>

            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {managerFields.map((field) => (
                <div key={field.key}>
                  <label className={tmFieldLabelClass} htmlFor={`profile-${field.key}`}>
                    {field.label}
                    {field.required ? " *" : ""}
                  </label>
                  <Input
                    id={`profile-${field.key}`}
                    value={profileData[field.key] ?? ""}
                    onChange={(e) =>
                      setProfileData((prev) => ({ ...prev, [field.key]: e.target.value }))
                    }
                    required={field.required}
                  />
                </div>
              ))}
              {managerFields.length === 0 ? (
                <p className="text-sm text-slate-500 dark:text-slate-400 sm:col-span-2 lg:col-span-3">
                  {t("users.noManagerFields")}
                </p>
              ) : null}
            </div>

            <div className="mt-4 space-y-2">
              <p className={tmFieldLabelClass}>{t("users.emailSection")}</p>
              <label className="flex items-center gap-2 text-sm text-slate-800 dark:text-slate-100">
                <input
                  type="radio"
                  name="email-mode"
                  checked={emailMode === "corporate"}
                  onChange={() => setEmailMode("corporate")}
                />
                {t("users.corporateEmail", {
                  domain: corporateDomain ? `@${corporateDomain}` : t("users.domainNotConfigured"),
                })}
              </label>
              {emailMode === "corporate" ? (
                <div className="flex flex-wrap items-center gap-2">
                  <Input
                    value={emailLocal}
                    onChange={(e) => setEmailLocal(e.target.value.replace(/@/g, ""))}
                    placeholder={t("users.usernamePlaceholder")}
                    className="max-w-xs"
                    required
                  />
                  {corporateDomain ? (
                    <span className="text-sm text-slate-600 dark:text-slate-400">@{corporateDomain}</span>
                  ) : (
                    <span className="text-xs text-amber-700 dark:text-amber-400">
                      {t("users.askAdminDomain")}
                    </span>
                  )}
                </div>
              ) : null}

              <label className="flex items-center gap-2 text-sm text-slate-800 dark:text-slate-100">
                <input
                  type="radio"
                  name="email-mode"
                  checked={emailMode === "explicit"}
                  onChange={() => setEmailMode("explicit")}
                />
                {t("users.explicitEmail")}
              </label>
              {emailMode === "explicit" ? (
                <Input
                  type="email"
                  value={explicitEmail}
                  onChange={(e) => setExplicitEmail(e.target.value)}
                  placeholder="user@example.com"
                  required
                />
              ) : null}

              <label className="flex items-center gap-2 text-sm text-slate-800 dark:text-slate-100">
                <input
                  type="radio"
                  name="email-mode"
                  checked={emailMode === "user_provided"}
                  onChange={() => setEmailMode("user_provided")}
                />
                {t("users.userProvidedEmail")}
              </label>
            </div>

            <div className="mt-4 space-y-2">
              <p className={tmFieldLabelClass}>{t("users.passwordSection")}</p>
              <label className="flex items-center gap-2 text-sm text-slate-800 dark:text-slate-100">
                <input
                  type="radio"
                  name="password-mode"
                  checked={passwordMode === "manager_set"}
                  onChange={() => setPasswordMode("manager_set")}
                />
                {t("users.managerSetPassword")}
              </label>
              {passwordMode === "manager_set" ? (
                <div className="flex flex-wrap items-end gap-2">
                  <div className="min-w-[200px] flex-1">
                    <Input
                      type="text"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder={t("users.passwordMinPlaceholder")}
                      minLength={10}
                      required
                    />
                  </div>
                  <select
                    className="rounded-md border border-slate-300 bg-white px-2 py-2 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                    value={passwordStrength}
                    onChange={(e) => setPasswordStrength(e.target.value as PasswordStrength)}
                  >
                    <option value="simple">{t("users.simple")}</option>
                    <option value="medium">{t("users.medium")}</option>
                    <option value="strong">{t("users.strong")}</option>
                  </select>
                  <Button
                    type="button"
                    variant="outline"
                    onClick={() => setPassword(generatePassword(passwordStrength))}
                  >
                    {t("common:actions.generate")}
                  </Button>
                </div>
              ) : null}

              <label className="flex items-center gap-2 text-sm text-slate-800 dark:text-slate-100">
                <input
                  type="radio"
                  name="password-mode"
                  checked={passwordMode === "user_provided"}
                  onChange={() => setPasswordMode("user_provided")}
                />
                {t("users.userProvidedPassword")}
              </label>
              {passwordMode === "user_provided" ? (
                <div className="rounded-md border border-slate-200 bg-white/70 p-3 dark:border-slate-700 dark:bg-slate-950/40">
                  <p className="mb-2 text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">
                    {t("users.passwordRequirements")}
                  </p>
                  <div className="flex flex-wrap items-end gap-3">
                    <div>
                      <label className={tmFieldLabelClass} htmlFor="inv-pw-min">
                        {t("users.minLengthLabel")}
                      </label>
                      <Input
                        id="inv-pw-min"
                        type="number"
                        min={8}
                        max={128}
                        value={passwordPolicy.min_length}
                        onChange={(e) =>
                          setPasswordPolicy((prev) => ({
                            ...prev,
                            min_length: Math.min(
                              128,
                              Math.max(8, Number(e.target.value) || 8),
                            ),
                          }))
                        }
                        className="w-28"
                      />
                    </div>
                    {(
                      [
                        ["require_uppercase", t("users.uppercaseLabel")],
                        ["require_lowercase", t("users.lowercaseLabel")],
                        ["require_digit", t("users.digitLabel")],
                        ["require_symbol", t("users.symbolLabel")],
                      ] as const
                    ).map(([key, label]) => (
                      <label
                        key={key}
                        className="flex items-center gap-2 text-sm text-slate-800 dark:text-slate-100"
                      >
                        <input
                          type="checkbox"
                          checked={passwordPolicy[key]}
                          onChange={(e) =>
                            setPasswordPolicy((prev) => ({
                              ...prev,
                              [key]: e.target.checked,
                            }))
                          }
                        />
                        {label}
                      </label>
                    ))}
                  </div>
                  <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                    {t("users.inviteeMustSatisfy", {
                      summary: passwordPolicySummary(passwordPolicy, t),
                    })}
                  </p>
                </div>
              ) : null}
            </div>

            <div className="mt-4">
              <label className={tmFieldLabelClass} htmlFor="inv-client">{t("users.serviceClient")}</label>
              <select
                id="inv-client"
                className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                value={targetClientId}
                onChange={(e) => setTargetClientId(e.target.value)}
                required
              >
                {settings?.clients.map((c) => (
                  <option key={c.client_id} value={c.client_id}>
                    {c.client_id}
                  </option>
                )) ?? (
                  <option value="">{t("users.noClients")}</option>
                )}
              </select>
            </div>

            {previewEmail ? (
              <p className="mt-3 text-xs text-slate-600 dark:text-slate-400">
                {t("users.emailPreview", { email: previewEmail })}
              </p>
            ) : null}

            <div className="mt-4 flex justify-end">
              <Button
                type="submit"
                disabled={busy || !targetClientId || (emailMode === "corporate" && !corporateDomain)}
                className="gap-1.5 bg-teal-700 hover:bg-teal-600 dark:bg-teal-600 dark:hover:bg-teal-500"
              >
                <Link2 size={16} aria-hidden />
                {t("users.generateLink")}
              </Button>
            </div>
          </form>
        ) : null}
      </Card>

      {invites.length > 0 ? (
        <Card className="space-y-2 border-slate-200/90 p-4 dark:border-slate-800/90">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
              {t("users.pendingInvitations")}
            </p>
            <Button
              type="button"
              variant="outline"
              className="text-red-700 dark:text-red-300"
              disabled={busy}
              onClick={() => void onCancelAllInvites()}
            >
              <X size={16} className="mr-1.5" aria-hidden />
              {t("users.cancelAll")}
            </Button>
          </div>
          <ul className="space-y-2 text-sm">
            {invites.map((inv) => (
              <li
                key={inv.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-200 px-3 py-2 dark:border-slate-800"
              >
                <span className="text-slate-800 dark:text-slate-100">
                  {inv.profile_display || "—"}
                  {inv.email ? ` · ${inv.email}` : ` · ${t("users.emailTbd")}`}
                  <span className="ml-2 text-xs text-slate-500 dark:text-slate-400">
                    → {inv.target_client_id}
                  </span>
                </span>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs text-slate-500 dark:text-slate-400">
                    {t("users.expires", { date: new Date(inv.expires_at).toLocaleString() })}
                  </span>
                  <Button
                    type="button"
                    variant="ghost"
                    className="text-red-600 hover:bg-red-50 hover:text-red-700 dark:text-red-400 dark:hover:bg-red-950/40"
                    disabled={busy}
                    onClick={() => void onCancelInvite(inv)}
                  >
                    <X size={16} aria-hidden />
                    <span className="ml-1.5">{t("users.cancel")}</span>
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        </Card>
      ) : null}

      {loading ? (
        <ListSkeleton rows={4} />
      ) : users.length === 0 ? (
        <EmptyState
          title={t("users.noUsersTitle")}
          description={
            debouncedSearch
              ? t("users.noSearchResults")
              : t("users.emptyDescription")
          }
        />
      ) : (
        <ul className="space-y-2">
          {users.map((u) => (
            <li key={u.id}>
              <Card className="flex flex-wrap items-center gap-3 border-slate-200/90 p-3 sm:flex-nowrap sm:p-4 dark:border-slate-800/90">
                <div
                  className="flex h-11 w-11 shrink-0 items-center justify-center rounded-full bg-gradient-to-br from-teal-500/90 to-cyan-600/90 text-sm font-semibold text-white shadow-sm"
                  aria-hidden
                >
                  {userInitials(displayName(u, profileSchema))}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <p className="truncate font-medium text-slate-900 dark:text-slate-100">
                      {displayName(u, profileSchema)}
                    </p>
                    <UserStatusBadge
                      active={u.is_active}
                      verified={u.email_verified}
                      locked={u.is_locked}
                    />
                  </div>
                  <p className="mt-0.5 truncate text-xs text-slate-500 dark:text-slate-400">
                    {u.email}
                    <span className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                    <span className="font-mono text-[11px]">{u.id}</span>
                  </p>
                </div>
                <div className="flex shrink-0 flex-wrap items-center gap-1">
                  <Button
                    type="button"
                    variant="ghost"
                    className={
                      u.is_locked
                        ? "text-teal-700 hover:bg-teal-50 dark:text-teal-300 dark:hover:bg-teal-950/40"
                        : "text-amber-700 hover:bg-amber-50 dark:text-amber-300 dark:hover:bg-amber-950/40"
                    }
                    disabled={busy}
                    onClick={() => void onToggleLock(u)}
                  >
                    {u.is_locked ? <LockOpen size={16} aria-hidden /> : <Lock size={16} aria-hidden />}
                    <span className="ml-1.5">
                      {u.is_locked ? t("users.unlock") : t("users.lock")}
                    </span>
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    className="text-red-600 hover:bg-red-50 hover:text-red-700 dark:text-red-400 dark:hover:bg-red-950/40"
                    disabled={busy}
                    onClick={() => void onDelete(u)}
                  >
                    <Trash2 size={16} aria-hidden />
                    <span className="ml-1.5">{t("users.remove")}</span>
                  </Button>
                </div>
              </Card>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
