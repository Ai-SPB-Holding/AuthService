import { apiClient } from "@/shared/api/http-client";
import { endpoints } from "@/shared/api/endpoints";

export type BlockedIpRow = {
  id: string;
  ip: string;
  status: string;
  reason: string;
  threat_score: number;
  blocked_at: string;
  expires_at: string | null;
  last_activity_at: string;
};

export type SecurityEventRow = {
  id: string;
  ip: string;
  event_type: string;
  severity: string;
  description: string;
  endpoint: string | null;
  user_agent: string | null;
  created_at: string;
};

export type WhitelistRow = {
  id: string;
  ip: string;
  comment: string;
  created_at: string;
  created_by: string;
};

export type BlockedListParams = {
  page?: number;
  limit?: number;
  status?: string;
  q?: string;
  sort?: string;
  order?: "asc" | "desc";
};

export type EventsListParams = {
  page?: number;
  limit?: number;
  ip?: string;
  event_type?: string;
  since?: string;
  until?: string;
};

export type HourlyBucket = { hour: string; count: number };
export type NamedCount = { name: string; count: number };

export async function fetchBlockedIps(params: BlockedListParams) {
  const { data } = await apiClient.get<{
    data: BlockedIpRow[];
    meta: { page: number; limit: number; total: number };
  }>(endpoints.admin.security.blocked, { params });
  return data;
}

export async function unblockIp(id: string) {
  const { data } = await apiClient.post<{ ok: boolean }>(
    endpoints.admin.security.unblock(id),
  );
  return data;
}

export async function fetchSecurityEvents(params: EventsListParams) {
  const { data } = await apiClient.get<{
    data: SecurityEventRow[];
    meta: { page: number; limit: number; total: number };
  }>(endpoints.admin.security.events, { params });
  return data;
}

export async function fetchWhitelist() {
  const { data } = await apiClient.get<{ data: WhitelistRow[] }>(
    endpoints.admin.security.whitelist,
  );
  return data;
}

export async function addWhitelist(ip: string, comment: string) {
  const { data } = await apiClient.post<WhitelistRow>(endpoints.admin.security.whitelist, {
    ip,
    comment,
  });
  return data;
}

export async function deleteWhitelist(id: string) {
  const { data } = await apiClient.delete<{ ok: boolean }>(
    endpoints.admin.security.whitelistItem(id),
  );
  return data;
}

export async function fetchSecurityMetrics(days = 7) {
  const { data } = await apiClient.get<{
    events_by_hour: HourlyBucket[];
    top_event_types: NamedCount[];
    top_blocked_ips: NamedCount[];
  }>(endpoints.admin.security.metrics, { params: { days } });
  return data;
}
