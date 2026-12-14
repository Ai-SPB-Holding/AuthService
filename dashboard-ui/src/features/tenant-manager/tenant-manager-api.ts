import axios from "axios";

import { tenantManagerEnv } from "@/shared/config/env-tenant-manager";
import type { PasswordPolicy } from "@/shared/lib/password-policy";
import type { UserProfileFieldDef } from "@/shared/types/user-profile";
import {
  clearTenantManagerSession,
  getTenantManagerToken,
  setTenantManagerSession,
} from "@/features/tenant-manager/tenant-manager-session-store";

export type { PasswordPolicy };

export const tenantManagerClient = axios.create({
  baseURL: tenantManagerEnv.apiBaseUrl,
  timeout: 20_000,
  headers: { "Content-Type": "application/json" },
});

export const tenantManagerPublicClient = axios.create({
  baseURL: tenantManagerEnv.apiBaseUrl,
  timeout: 20_000,
  headers: { "Content-Type": "application/json" },
});

tenantManagerClient.interceptors.request.use((config) => {
  const token = getTenantManagerToken();
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

export type TenantManagerUser = {
  id: string;
  tenant_id: string;
  email: string;
  profile_data?: Record<string, unknown> | null;
  is_active: boolean;
  is_locked: boolean;
  email_verified: boolean;
  registration_source: string;
  created_at: string;
};

export type TenantManagerSettings = {
  corporate_mail_domain: string | null;
  user_profile_schema: UserProfileFieldDef[];
  clients: Array<{ client_id: string }>;
};

export type InviteEmailMode = "corporate" | "explicit" | "user_provided";
export type InvitePasswordMode = "manager_set" | "user_provided";

export type CreateInvitePayload = {
  profile_data: Record<string, string>;
  email_mode: InviteEmailMode;
  email_local?: string;
  email?: string;
  password_mode: InvitePasswordMode;
  password?: string;
  password_policy?: PasswordPolicy;
  target_client_id: string;
};

export type CreateInviteResponse = {
  id: string;
  invite_url: string;
  expires_at: string;
};

export type InviteListRow = {
  id: string;
  profile_data: Record<string, unknown>;
  profile_display: string;
  email_mode: InviteEmailMode;
  email?: string | null;
  password_mode: InvitePasswordMode;
  target_client_id: string;
  expires_at: string;
  created_at: string;
};

export type InvitePublicView = {
  profile_data: Record<string, unknown>;
  profile_fields: UserProfileFieldDef[];
  user_fill_fields: UserProfileFieldDef[];
  profile_display: string;
  email_mode: InviteEmailMode;
  email?: string | null;
  email_masked?: string | null;
  corporate_mail_domain?: string | null;
  password_mode: InvitePasswordMode;
  target_client_id: string;
  requires_email_input: boolean;
  requires_email_verification: boolean;
  requires_password_input: boolean;
  password_policy: PasswordPolicy;
  expires_at: string;
};

export async function loginTenantManager(tenantId: string, email: string, password: string) {
  const { data } = await tenantManagerClient.post<{
    access_token: string;
    tenant_id: string;
  }>("/tenant-manager/v1/session", {
    tenant_id: tenantId,
    email,
    password,
  });
  setTenantManagerSession(data.access_token, data.tenant_id);
  return data;
}

export async function fetchTenantManagerSession() {
  const { data } = await tenantManagerClient.get<{ tenant_id: string; user_id: string }>(
    "/tenant-manager/v1/session",
  );
  return data;
}

export async function logoutTenantManager() {
  clearTenantManagerSession();
}

export async function fetchTenantManagerSettings() {
  const { data } = await tenantManagerClient.get<TenantManagerSettings>(
    "/tenant-manager/v1/settings",
  );
  return data;
}

export async function listTenantManagerUsers(q?: string) {
  const { data } = await tenantManagerClient.get<TenantManagerUser[]>("/tenant-manager/v1/users", {
    params: q ? { q } : undefined,
  });
  return data;
}

export async function deleteTenantManagerUser(userId: string) {
  await tenantManagerClient.delete(`/tenant-manager/v1/users/${userId}`);
}

export async function patchTenantManagerUser(
  userId: string,
  payload: { is_locked?: boolean; is_active?: boolean },
) {
  const { data } = await tenantManagerClient.patch<TenantManagerUser>(
    `/tenant-manager/v1/users/${userId}`,
    payload,
  );
  return data;
}

export async function listTenantManagerInvites() {
  const { data } = await tenantManagerClient.get<InviteListRow[]>("/tenant-manager/v1/invites");
  return data;
}

export async function createTenantManagerInvite(payload: CreateInvitePayload) {
  const { data } = await tenantManagerClient.post<CreateInviteResponse>(
    "/tenant-manager/v1/invites",
    payload,
  );
  return data;
}

export async function cancelTenantManagerInvite(inviteId: string) {
  await tenantManagerClient.delete(`/tenant-manager/v1/invites/${inviteId}`);
}

export async function cancelAllTenantManagerInvites() {
  const { data } = await tenantManagerClient.delete<{ ok: boolean; deleted: number }>(
    "/tenant-manager/v1/invites",
  );
  return data;
}

export async function fetchInviteByToken(token: string) {
  const { data } = await tenantManagerPublicClient.get<InvitePublicView>(
    `/tenant-manager/v1/invites/by-token/${encodeURIComponent(token)}`,
  );
  return data;
}

export async function sendInviteEmailCode(token: string, email: string) {
  const { data } = await tenantManagerPublicClient.post<{ ok: boolean; resend_after_seconds: number }>(
    `/tenant-manager/v1/invites/by-token/${encodeURIComponent(token)}/send-email-code`,
    { email },
  );
  return data;
}

export async function verifyInviteEmailCode(token: string, email: string, code: string) {
  const { data } = await tenantManagerPublicClient.post<{ ok: boolean }>(
    `/tenant-manager/v1/invites/by-token/${encodeURIComponent(token)}/verify-email-code`,
    { email, code },
  );
  return data;
}

export async function acceptInvite(
  token: string,
  payload: { email?: string; password?: string; profile_data?: Record<string, string> },
) {
  const { data } = await tenantManagerPublicClient.post<{ redirect_to: string; user_id: string }>(
    `/tenant-manager/v1/invites/by-token/${encodeURIComponent(token)}`,
    payload,
  );
  return data;
}
