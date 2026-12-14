import { useEffect, useState, type PropsWithChildren } from "react";

import { initI18n } from "@/features/i18n/i18n";
import { readStoredLocale, DEFAULT_LOCALE } from "@/features/i18n/locale-config";
import { useLocaleStore } from "@/features/i18n/locale-store";

export function I18nProvider({ children }: PropsWithChildren) {
  const [ready, setReady] = useState(false);
  const setLocale = useLocaleStore((s) => s.setLocale);

  useEffect(() => {
    void (async () => {
      await initI18n();
      setLocale(readStoredLocale() ?? DEFAULT_LOCALE);
      setReady(true);
    })();
  }, [setLocale]);

  if (!ready) return null;
  return children;
}
