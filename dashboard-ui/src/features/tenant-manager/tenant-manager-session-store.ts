const TOKEN_KEY = "tenant_manager_access_token";
const TENANT_KEY = "tenant_manager_tenant_id";

export function getTenantManagerToken(): string | null {
  return sessionStorage.getItem(TOKEN_KEY);
}

export function setTenantManagerSession(token: string, tenantId: string) {
  sessionStorage.setItem(TOKEN_KEY, token);
  sessionStorage.setItem(TENANT_KEY, tenantId);
}

export function getTenantManagerTenantId(): string | null {
  return sessionStorage.getItem(TENANT_KEY);
}

export function clearTenantManagerSession() {
  sessionStorage.removeItem(TOKEN_KEY);
  sessionStorage.removeItem(TENANT_KEY);
}
