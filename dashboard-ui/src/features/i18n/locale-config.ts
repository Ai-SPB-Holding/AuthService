export const SUPPORTED_LOCALES = ["en", "ru", "th", "ar", "zh"] as const;

export type AppLocale = (typeof SUPPORTED_LOCALES)[number];

export const LOCALE_STORAGE_KEY = "auth.locale";

export const DEFAULT_LOCALE: AppLocale = "en";

export const RTL_LOCALES: AppLocale[] = ["ar"];

export function isAppLocale(value: string): value is AppLocale {
  return (SUPPORTED_LOCALES as readonly string[]).includes(value);
}

export function localeDirection(locale: AppLocale): "ltr" | "rtl" {
  return RTL_LOCALES.includes(locale) ? "rtl" : "ltr";
}

export function readStoredLocale(): AppLocale | null {
  if (typeof localStorage === "undefined") return null;
  const raw = localStorage.getItem(LOCALE_STORAGE_KEY);
  return raw && isAppLocale(raw) ? raw : null;
}

export function persistLocale(locale: AppLocale) {
  if (typeof localStorage !== "undefined") {
    localStorage.setItem(LOCALE_STORAGE_KEY, locale);
  }
}

export function applyDocumentLocale(locale: AppLocale) {
  const root = document.documentElement;
  root.lang = locale;
  root.dir = localeDirection(locale);
}
