export const devPortalEnv = {
  apiBaseUrl: import.meta.env.VITE_API_BASE_URL ?? "/api",
  appName: import.meta.env.VITE_APP_NAME ?? "Auth Dev Portal",
  devPortalHost: (import.meta.env.VITE_DEV_PORTAL_HOST as string) ?? "dauth.ai-spbholding.ru",
  issuerUrl: (import.meta.env.VITE_ISSUER_URL as string) ?? "https://auth.24ai-spbconsult.ru",
  oauthBaseUrl: (import.meta.env.VITE_OAUTH_BASE_URL as string) ?? `https://${import.meta.env.VITE_DEV_PORTAL_HOST ?? "dauth.ai-spbholding.ru"}`,
};
