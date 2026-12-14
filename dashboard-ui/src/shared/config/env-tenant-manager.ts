export const tenantManagerEnv = {
  apiBaseUrl: import.meta.env.VITE_API_BASE_URL ?? "/api",
  appName: import.meta.env.VITE_APP_NAME ?? "Tenant Manager",
  tenantManagerAudience:
    (import.meta.env.VITE_TENANT_MANAGER_AUDIENCE as string) ?? "tenant-manager-api",
};
