import { apiClient } from "@/shared/api/http-client";
import { endpoints } from "@/shared/api/endpoints";

export type TrafficClass = "client" | "external";

export type IpTrafficSort =
  | "peer_key"
  | "inbound_requests"
  | "inbound_bytes"
  | "egress_bytes"
  | "outbound_requests"
  | "outbound_bytes"
  | "first_seen_at"
  | "last_seen_at"
  | "avg_per_day";

export type IpTrafficOrder = "asc" | "desc";

export type IpTrafficRow = {
  peer_key: string;
  traffic_class: TrafficClass;
  inbound_requests: number;
  inbound_bytes: number;
  egress_bytes: number;
  outbound_requests: number;
  outbound_bytes: number;
  first_seen_at: string;
  last_seen_at: string;
  avg_requests_per_day: number;
};

export type IpAccessStatsResponse = {
  data: IpTrafficRow[];
  meta: {
    page: number;
    limit: number;
    total: number;
  };
};

export type IpAccessStatsParams = {
  page?: number;
  limit?: number;
  q?: string;
  traffic_class?: TrafficClass | "";
  sort?: IpTrafficSort;
  order?: IpTrafficOrder;
  since?: string;
  until?: string;
};

export async function fetchIpAccessStats(params: IpAccessStatsParams = {}) {
  const { data } = await apiClient.get<IpAccessStatsResponse>(endpoints.admin.ipAccess.stats, {
    params: {
      page: params.page ?? 1,
      limit: params.limit ?? 50,
      ...(params.q?.trim() ? { q: params.q.trim() } : {}),
      ...(params.traffic_class ? { traffic_class: params.traffic_class } : {}),
      ...(params.sort ? { sort: params.sort } : {}),
      ...(params.order ? { order: params.order } : {}),
      ...(params.since ? { since: params.since } : {}),
      ...(params.until ? { until: params.until } : {}),
    },
  });
  return data;
}
