import { apiClient } from "@/shared/api/http-client";
import { endpoints } from "@/shared/api/endpoints";
import { env } from "@/shared/config/env";

import type { UserProfileFieldDef } from "@/shared/types/user-profile";

export type TenantRow = {
  id: string;
  name: string;
  corporate_mail_domain?: string | null;
  user_profile_schema?: UserProfileFieldDef[];
  created_at: string;
  manager_count: number;
  client_count: number;
};

export type TenantManagerRow = {
  user_id: string;
  email: string;
  created_at: string;
};

export async function listTenants() {
  const { data } = await apiClient.get<TenantRow[]>(endpoints.admin.tenants.list);
  return data;
}

export async function createTenant(name: string, corporateMailDomain?: string) {
  const { data } = await apiClient.post<TenantRow>(endpoints.admin.tenants.create, {
    name,
    corporate_mail_domain: corporateMailDomain?.trim() || undefined,
  });
  return data;
}

export async function updateTenant(
  id: string,
  payload: {
    name?: string;
    corporate_mail_domain?: string | null;
    user_profile_schema?: UserProfileFieldDef[];
  },
) {
  const { data } = await apiClient.patch<TenantRow>(endpoints.admin.tenants.detail(id), payload);
  return data;
}

export async function listTenantManagers(tenantId: string) {
  const { data } = await apiClient.get<TenantManagerRow[]>(
    endpoints.admin.tenants.managers(tenantId),
  );
  return data;
}

export async function setTenantManagers(tenantId: string, userIds: string[]) {
  const { data } = await apiClient.put<TenantManagerRow[]>(
    endpoints.admin.tenants.managers(tenantId),
    { user_ids: userIds },
  );
  return data;
}

export function tenantManagerPanelUrl(): string {
  const base = env.tenantManagerPublicUrl.replace(/\/$/, "");
  return `${base}/`;
}
