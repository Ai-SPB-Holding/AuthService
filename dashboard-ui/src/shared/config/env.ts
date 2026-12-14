const dev = import.meta.env.DEV;

/**
 * Local-only demo prefill; never enable in production builds.
 */
function loginDevDefaults() {
  const aud = (import.meta.env.VITE_DEV_AUDIENCE as string) ?? import.meta.env.VITE_DEFAULT_AUDIENCE ?? "auth-service";
  if (!dev) {
    return { tenant: "", email: "", password: "", audience: aud };
  }
  return {
    tenant: import.meta.env.VITE_DEV_TENANT_ID ?? "",
    email: import.meta.env.VITE_DEV_EMAIL ?? "",
    password: import.meta.env.VITE_DEV_PASSWORD ?? "",
    audience: aud,
  };
}

function defaultTenantManagerPublicUrl(): string {
  if (import.meta.env.VITE_TENANT_MANAGER_PUBLIC_URL) {
    return String(import.meta.env.VITE_TENANT_MANAGER_PUBLIC_URL);
  }
  if (dev) {
    return "http://localhost:5176/tenant-manager/";
  }
  if (typeof window !== "undefined") {
    return `${window.location.origin.replace(/\/$/, "")}/tenant-manager/`;
  }
  return "/tenant-manager/";
}

export const env = {
  apiBaseUrl: import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8080",
  appName: import.meta.env.VITE_APP_NAME ?? "Auth Admin",
  sseUrl: import.meta.env.VITE_SSE_URL ?? "http://localhost:8080/events",
  /** Public URL of the Tenant Manager SPA (separate from admin dashboard in local/docker). */
  tenantManagerPublicUrl: defaultTenantManagerPublicUrl(),
  /** Default admin API audience (must match `AUTH__ADMIN_API_AUDIENCE` on the server). */
  defaultAudience: import.meta.env.VITE_DEFAULT_AUDIENCE ?? "auth-service",
  /** Shown on login to reduce confusion between environments (e.g. dev, staging, prod). */
  envName: (import.meta.env.VITE_ENV_NAME as string) ?? (dev ? "development" : "production"),
  /** If true, login requests `set_idp_session` for OIDC browser authorize flow. */
  setIdpSessionOnLogin: import.meta.env.VITE_SET_IDP_SESSION === "true",
  loginDevDefaults,
};
