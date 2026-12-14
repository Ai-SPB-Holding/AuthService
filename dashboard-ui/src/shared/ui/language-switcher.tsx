import { Languages } from "lucide-react";
import { useTranslation } from "react-i18next";

import { SUPPORTED_LOCALES, type AppLocale } from "@/features/i18n/locale-config";
import { useLocaleStore } from "@/features/i18n/locale-store";
import { cn } from "@/shared/lib/cn";

type Props = {
  className?: string;
  compact?: boolean;
};

export function LanguageSwitcher({ className, compact }: Props) {
  const { t } = useTranslation("common");
  const locale = useLocaleStore((s) => s.locale);
  const setLocale = useLocaleStore((s) => s.setLocale);

  return (
    <label
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border border-slate-300/90 bg-white/90 px-2 py-1.5 text-sm dark:border-slate-700 dark:bg-slate-900/90",
        className,
      )}
    >
      <Languages size={16} className="shrink-0 opacity-70" aria-hidden />
      {!compact ? (
        <span className="hidden text-xs text-slate-500 sm:inline dark:text-slate-400">
          {t("language.label")}
        </span>
      ) : null}
      <select
        value={locale}
        onChange={(e) => setLocale(e.target.value as AppLocale)}
        className="max-w-[7rem] cursor-pointer bg-transparent text-sm outline-none"
        aria-label={t("language.label")}
      >
        {SUPPORTED_LOCALES.map((code) => (
          <option key={code} value={code}>
            {t(`language.names.${code}`)}
          </option>
        ))}
      </select>
    </label>
  );
}
