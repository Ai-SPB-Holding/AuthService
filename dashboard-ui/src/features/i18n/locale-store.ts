import { create } from "zustand";

import {
  applyDocumentLocale,
  DEFAULT_LOCALE,
  persistLocale,
  readStoredLocale,
  type AppLocale,
} from "@/features/i18n/locale-config";
import { changeAppLanguage } from "@/features/i18n/i18n";

type LocaleStore = {
  locale: AppLocale;
  setLocale: (locale: AppLocale) => void;
};

export const useLocaleStore = create<LocaleStore>((set) => ({
  locale: readStoredLocale() ?? DEFAULT_LOCALE,
  setLocale: (locale) => {
    persistLocale(locale);
    applyDocumentLocale(locale);
    void changeAppLanguage(locale);
    set({ locale });
  },
}));
