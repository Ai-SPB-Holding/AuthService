import i18n from "i18next";
import { initReactI18next } from "react-i18next";

import {
  applyDocumentLocale,
  DEFAULT_LOCALE,
  readStoredLocale,
  type AppLocale,
} from "@/features/i18n/locale-config";

import enAdmin from "@/features/i18n/locales/en/admin.json";
import enCommon from "@/features/i18n/locales/en/common.json";
import enTenantManager from "@/features/i18n/locales/en/tenantManager.json";
import ruAdmin from "@/features/i18n/locales/ru/admin.json";
import ruCommon from "@/features/i18n/locales/ru/common.json";
import ruTenantManager from "@/features/i18n/locales/ru/tenantManager.json";
import thAdmin from "@/features/i18n/locales/th/admin.json";
import thCommon from "@/features/i18n/locales/th/common.json";
import thTenantManager from "@/features/i18n/locales/th/tenantManager.json";
import arAdmin from "@/features/i18n/locales/ar/admin.json";
import arCommon from "@/features/i18n/locales/ar/common.json";
import arTenantManager from "@/features/i18n/locales/ar/tenantManager.json";
import zhAdmin from "@/features/i18n/locales/zh/admin.json";
import zhCommon from "@/features/i18n/locales/zh/common.json";
import zhTenantManager from "@/features/i18n/locales/zh/tenantManager.json";

let initialized = false;

export async function initI18n() {
  if (initialized) return i18n;
  const locale = readStoredLocale() ?? DEFAULT_LOCALE;
  applyDocumentLocale(locale);

  await i18n.use(initReactI18next).init({
    lng: locale,
    fallbackLng: DEFAULT_LOCALE,
    supportedLngs: ["en", "ru", "th", "ar", "zh"],
    ns: ["common", "admin", "tenantManager"],
    defaultNS: "common",
    resources: {
      en: { common: enCommon, admin: enAdmin, tenantManager: enTenantManager },
      ru: { common: ruCommon, admin: ruAdmin, tenantManager: ruTenantManager },
      th: { common: thCommon, admin: thAdmin, tenantManager: thTenantManager },
      ar: { common: arCommon, admin: arAdmin, tenantManager: arTenantManager },
      zh: { common: zhCommon, admin: zhAdmin, tenantManager: zhTenantManager },
    },
    interpolation: { escapeValue: false },
  });

  initialized = true;
  return i18n;
}

export async function changeAppLanguage(locale: AppLocale) {
  if (!initialized) await initI18n();
  applyDocumentLocale(locale);
  await i18n.changeLanguage(locale);
}

export { i18n };
