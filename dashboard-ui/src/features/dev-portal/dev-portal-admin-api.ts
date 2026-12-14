import { apiClient } from "@/shared/api/http-client";
import { endpoints } from "@/shared/api/endpoints";

export type DevPortalKeyRow = {
  id: string;
  tenant_id: string;
  key_prefix: string;
  label?: string | null;
  client_row_id?: string | null;
  client_id?: string | null;
  preset_client_id?: string | null;
  expires_at?: string | null;
  revoked_at?: string | null;
  last_used_at?: string | null;
  created_at: string;
  status: string;
};

export type CreateDevPortalKeyPayload = {
  label?: string;
  client_id?: string;
  preset_client_id?: string;
  expires_at?: string;
};

export type CreateDevPortalKeyResponse = {
  id: string;
  key_prefix: string;
  key: string;
  dashboard_url: string;
  message: string;
};

export async function listDevPortalKeys() {
  const { data } = await apiClient.get<DevPortalKeyRow[]>(endpoints.admin.devPortalKeys.list);
  return data;
}

export async function createDevPortalKey(payload: CreateDevPortalKeyPayload) {
  const { data } = await apiClient.post<CreateDevPortalKeyResponse>(
    endpoints.admin.devPortalKeys.create,
    payload,
  );
  return data;
}

export async function createDevPortalKeyForClient(clientRowId: string, payload?: CreateDevPortalKeyPayload) {
  const { data } = await apiClient.post<CreateDevPortalKeyResponse>(
    endpoints.admin.clients.devPortalKey(clientRowId),
    payload ?? {},
  );
  return data;
}

export async function revokeDevPortalKey(id: string) {
  const { data } = await apiClient.post<{ ok: boolean }>(endpoints.admin.devPortalKeys.revoke(id));
  return data;
}

export async function deleteDevPortalKey(id: string) {
  const { data } = await apiClient.delete<{ ok: boolean }>(endpoints.admin.devPortalKeys.remove(id));
  return data;
}
