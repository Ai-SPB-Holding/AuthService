import type { PropsWithChildren, ReactNode } from "react";
import { Building2, Copy, LogOut, Moon, Sun, UsersRound } from "lucide-react";
import { useTranslation } from "react-i18next";

import { useThemeStore } from "@/features/theme/theme-store";
import { cn } from "@/shared/lib/cn";
import { Button } from "@/shared/ui/button";
import { Card } from "@/shared/ui/card";
import { LanguageSwitcher } from "@/shared/ui/language-switcher";

const assetBase = import.meta.env.BASE_URL;

export const tmFieldLabelClass =
  "mb-1 block text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400";

type ShellProps = PropsWithChildren<{
  tenantId?: string | null;
  onLogout: () => void;
}>;

export function TenantManagerAppShell({ tenantId, onLogout, children }: ShellProps) {
  const { t } = useTranslation("tenantManager");
  const theme = useThemeStore((s) => s.theme);
  const toggleTheme = useThemeStore((s) => s.toggleTheme);

  return (
    <div className="min-h-dvh bg-gradient-to-b from-teal-50/80 via-slate-50 to-slate-100 dark:from-slate-950 dark:via-slate-950 dark:to-slate-900">
      <header className="sticky top-0 z-20 border-b border-teal-200/60 bg-white/80 backdrop-blur-md dark:border-teal-900/40 dark:bg-slate-950/80">
        <div className="mx-auto flex max-w-4xl items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <img
              src={`${assetBase}favicon.png`}
              alt=""
              className="h-10 w-10 shrink-0 rounded-full ring-2 ring-teal-500/30"
            />
            <div className="min-w-0">
              <p className="truncate text-sm font-semibold text-slate-900 dark:text-slate-100">
                {t("shell.title")}
              </p>
              <p className="truncate text-xs text-slate-500 dark:text-slate-400">
                {t("shell.subtitle")}
              </p>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            {tenantId ? <TenantIdChip tenantId={tenantId} /> : null}
            <LanguageSwitcher compact />
            <Button
              type="button"
              variant="ghost"
              className="px-2"
              onClick={toggleTheme}
              aria-label={t("shell.toggleTheme")}
            >
              {theme === "light" ? <Moon size={18} /> : <Sun size={18} />}
            </Button>
            <Button type="button" variant="outline" onClick={onLogout} className="gap-1.5">
              <LogOut size={16} aria-hidden />
              <span className="hidden sm:inline">{t("shell.logout")}</span>
            </Button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-4xl px-4 py-6 sm:px-6 sm:py-8">{children}</main>
    </div>
  );
}

function TenantIdChip({ tenantId }: { tenantId: string }) {
  const { t } = useTranslation("tenantManager");
  const short = `${tenantId.slice(0, 8)}…`;

  async function copy() {
    try {
      await navigator.clipboard.writeText(tenantId);
    } catch {
      /* ignore */
    }
  }

  return (
    <button
      type="button"
      onClick={() => void copy()}
      title={t("shell.copyTenantId", { id: tenantId })}
      className="hidden items-center gap-1.5 rounded-full border border-teal-200/80 bg-teal-50/80 px-2.5 py-1 text-xs font-medium text-teal-900 transition hover:bg-teal-100 sm:inline-flex dark:border-teal-800 dark:bg-teal-950/50 dark:text-teal-100 dark:hover:bg-teal-900/60"
    >
      <Building2 size={14} aria-hidden />
      <span className="font-mono">{short}</span>
      <Copy size={12} className="opacity-60" aria-hidden />
    </button>
  );
}

export function TenantManagerLoginShell({ children }: PropsWithChildren) {
  const { t } = useTranslation("tenantManager");

  return (
    <div className="relative flex min-h-dvh items-center justify-center overflow-hidden bg-gradient-to-br from-teal-100 via-slate-100 to-cyan-100 p-4 dark:from-slate-950 dark:via-slate-900 dark:to-teal-950">
      <div
        className="pointer-events-none absolute -left-24 top-10 h-72 w-72 rounded-full bg-teal-400/20 blur-3xl dark:bg-teal-600/10"
        aria-hidden
      />
      <div
        className="pointer-events-none absolute -bottom-16 right-0 h-80 w-80 rounded-full bg-cyan-400/20 blur-3xl dark:bg-cyan-700/10"
        aria-hidden
      />
      <Card className="relative w-full max-w-md space-y-5 border-teal-200/50 p-6 shadow-xl dark:border-teal-900/40 sm:p-8">
        <TenantManagerBrand
          title={t("login.title")}
          subtitle={t("login.subtitle")}
        />
        {children}
      </Card>
    </div>
  );
}

export function TenantManagerBrand({
  title,
  subtitle,
}: {
  title: string;
  subtitle?: ReactNode;
}) {
  return (
    <div className="flex items-start gap-3">
      <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl bg-gradient-to-br from-teal-500 to-cyan-600 text-white shadow-md">
        <UsersRound size={24} aria-hidden />
      </div>
      <div className="min-w-0">
        <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          {title}
        </h1>
        {subtitle ? (
          <p className="mt-1 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
            {subtitle}
          </p>
        ) : null}
      </div>
    </div>
  );
}

export function TenantManagerSection({
  title,
  description,
  children,
  className,
}: PropsWithChildren<{ title: string; description?: string; className?: string }>) {
  return (
    <section className={cn("space-y-4", className)}>
      <div>
        <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">{title}</h2>
        {description ? (
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{description}</p>
        ) : null}
      </div>
      {children}
    </section>
  );
}

export function TenantManagerStat({
  label,
  value,
  hint,
}: {
  label: string;
  value: string | number;
  hint?: string;
}) {
  return (
    <Card className="border-teal-100/80 bg-white/70 p-4 dark:border-teal-900/30 dark:bg-slate-900/60">
      <p className="text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">
        {label}
      </p>
      <p className="mt-1 text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">
        {value}
      </p>
      {hint ? (
        <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{hint}</p>
      ) : null}
    </Card>
  );
}

export function UserStatusBadge({
  active,
  verified,
  locked,
}: {
  active: boolean;
  verified: boolean;
  locked: boolean;
}) {
  const { t } = useTranslation("tenantManager");

  if (locked) {
    return (
      <span className="inline-flex rounded-full bg-amber-100 px-2 py-0.5 text-[11px] font-medium text-amber-900 dark:bg-amber-950/60 dark:text-amber-200">
        {t("status.locked")}
      </span>
    );
  }
  if (!active) {
    return (
      <span className="inline-flex rounded-full bg-slate-200 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:bg-slate-700 dark:text-slate-200">
        {t("status.inactive")}
      </span>
    );
  }
  if (verified) {
    return (
      <span className="inline-flex rounded-full bg-teal-100 px-2 py-0.5 text-[11px] font-medium text-teal-900 dark:bg-teal-950/60 dark:text-teal-200">
        {t("status.verified")}
      </span>
    );
  }
  return (
    <span className="inline-flex rounded-full bg-sky-100 px-2 py-0.5 text-[11px] font-medium text-sky-900 dark:bg-sky-950/60 dark:text-sky-200">
      {t("status.active")}
    </span>
  );
}

export function userInitials(email: string): string {
  const part = email.split("@")[0] ?? "?";
  const bits = part.split(/[._-]+/).filter(Boolean);
  if (bits.length >= 2) {
    return (bits[0][0] + bits[1][0]).toUpperCase();
  }
  return part.slice(0, 2).toUpperCase();
}
