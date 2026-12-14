import type { PropsWithChildren, ReactNode } from "react";

import { cn } from "@/shared/lib/cn";
import { Card } from "@/shared/ui/card";

const assetBase = import.meta.env.BASE_URL;

export const devPortalFieldLabelClass =
  "text-xs font-medium text-slate-700 dark:text-slate-300";

export const devPortalSelectClass =
  "w-full rounded-md border border-slate-300/90 bg-white/95 px-3 py-2 text-sm text-slate-900 outline-none ring-offset-1 transition focus:border-rose-500 focus:ring-2 focus:ring-rose-500/40 dark:border-slate-700 dark:bg-slate-900/90 dark:text-slate-100";

type DevPortalShellProps = PropsWithChildren<{
  title: string;
  subtitle?: ReactNode;
  maxWidth?: "md" | "lg" | "3xl";
  className?: string;
}>;

export function DevPortalShell({
  title,
  subtitle,
  maxWidth = "lg",
  className,
  children,
}: DevPortalShellProps) {
  const widthClass =
    maxWidth === "md" ? "max-w-md" : maxWidth === "3xl" ? "max-w-3xl" : "max-w-lg";

  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-100 p-4 dark:bg-slate-950">
      <div className={cn("w-full", widthClass, className)}>
        <Card className="space-y-4 p-4 sm:p-6">
          <DevPortalHeader title={title} subtitle={subtitle} />
          {children}
        </Card>
      </div>
    </div>
  );
}

export function DevPortalHeader({ title, subtitle }: { title: string; subtitle?: ReactNode }) {
  return (
    <div className="flex items-start gap-3">
      <img
        src={`${assetBase}favicon.png`}
        alt=""
        className="brand-logo h-12 w-12 shrink-0 rounded-full object-cover"
      />
      <div className="min-w-0">
        <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">{title}</h1>
        {subtitle ? (
          <div className="mt-0.5 text-sm text-slate-500 dark:text-slate-400">{subtitle}</div>
        ) : null}
      </div>
    </div>
  );
}

export function DevPortalScreen({
  children,
  className,
}: PropsWithChildren<{ className?: string }>) {
  return (
    <div
      className={cn(
        "min-h-screen bg-slate-100 p-4 text-slate-900 dark:bg-slate-950 dark:text-slate-100",
        className,
      )}
    >
      {children}
    </div>
  );
}
