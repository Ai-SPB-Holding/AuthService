import axios from "axios";

import { devPortalEnv } from "@/shared/config/env-dev-portal";
import {
  clearDevPortalToken,
  getDevPortalToken,
  setDevPortalToken,
} from "@/features/dev-portal/dev-portal-session-store";
import type { OAuthClientRow } from "@/shared/types/oauth-client";
import type { ClientExportBundle, ClientExportEntry } from "@/shared/types/client-export";
import type { ClientWritePayload, CreateClientResponse } from "@/features/clients/clients-api";

export const devPortalClient = axios.create({
  baseURL: devPortalEnv.apiBaseUrl,
  timeout: 20_000,
  headers: { "Content-Type": "application/json" },
});

devPortalClient.interceptors.request.use((config) => {
  const token = getDevPortalToken();
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

export type DevPortalSessionInfo = {
  tenant_id: string;
  client_row_id?: string | null;
  client_id?: string | null;
  can_create_client: boolean;
};

export type DevPortalSessionExchange = DevPortalSessionInfo & {
  access_token: string;
  token_type: string;
  expires_in: number;
};

export async function exchangeDevPortalSession(key: string, clientId: string) {
  const { data } = await devPortalClient.post<DevPortalSessionExchange>("/dev-portal/session", {
    key,
    client_id: clientId,
  });
  setDevPortalToken(data.access_token);
  return data;
}

export async function fetchDevPortalSession() {
  const { data } = await devPortalClient.get<DevPortalSessionInfo>("/dev-portal/session");
  return data;
}

export async function fetchDevPortalClient(clientId: string) {
  const { data } = await devPortalClient.get<OAuthClientRow>(`/dev-portal/clients/${encodeURIComponent(clientId)}`);
  return data;
}

export async function updateDevPortalClient(clientId: string, payload: ClientWritePayload) {
  const { data } = await devPortalClient.put<{ ok: boolean }>(
    `/dev-portal/clients/${encodeURIComponent(clientId)}`,
    payload,
  );
  return data;
}

export async function createDevPortalClient(payload: ClientWritePayload & { client_id: string }) {
  const { data } = await devPortalClient.post<CreateClientResponse>("/dev-portal/clients", payload);
  return data;
}

export async function rotateDevPortalClientSecret(clientId: string) {
  const { data } = await devPortalClient.post<{ ok: boolean; client_secret: string; message: string }>(
    `/dev-portal/clients/${encodeURIComponent(clientId)}/rotate-secret`,
  );
  return data;
}

export async function exportDevPortalClient(clientId: string) {
  const { data } = await devPortalClient.get<ClientExportBundle>(
    `/dev-portal/clients/${encodeURIComponent(clientId)}/export`,
  );
  return data;
}

export async function importDevPortalClientConfig(clientId: string, entry: ClientExportEntry) {
  const { data } = await devPortalClient.post<{ ok: boolean }>(
    `/dev-portal/clients/${encodeURIComponent(clientId)}/import-config`,
    entry,
  );
  return data;
}

export function logoutDevPortal() {
  clearDevPortalToken();
}

export type DevPortalUserRow = {
  id: string;
  tenant_id: string;
  email: string;
  email_verified: boolean;
  is_active: boolean;
  is_locked: boolean;
  registration_source: string;
  created_at: string;
};

export async function fetchDevPortalClientUsers(clientId: string, q?: string) {
  const { data } = await devPortalClient.get<DevPortalUserRow[]>(
    `/dev-portal/clients/${encodeURIComponent(clientId)}/users`,
    { params: q ? { q } : undefined },
  );
  return data;
}

export async function createDevPortalClientUser(
  clientId: string,
  payload: { email: string; password: string; email_verified?: boolean },
) {
  const { data } = await devPortalClient.post<{ id: string; tenant_id: string; email: string }>(
    `/dev-portal/clients/${encodeURIComponent(clientId)}/users`,
    payload,
  );
  return data;
}

export async function deleteDevPortalClientUser(clientId: string, userId: string) {
  const { data } = await devPortalClient.delete<{ ok: boolean }>(
    `/dev-portal/clients/${encodeURIComponent(clientId)}/users/${encodeURIComponent(userId)}`,
  );
  return data;
}
