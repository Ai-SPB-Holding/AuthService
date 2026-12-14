import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import {
  addWhitelist,
  deleteWhitelist,
  fetchBlockedIps,
  fetchSecurityEvents,
  fetchSecurityMetrics,
  fetchWhitelist,
  unblockIp,
  type BlockedListParams,
  type EventsListParams,
} from "@/features/security/security-api";
import { isAppApiError } from "@/shared/api/api-error";

export const blockedQueryKey = (p: BlockedListParams) => ["admin", "security", "blocked", p] as const;
export const eventsQueryKey = (p: EventsListParams) => ["admin", "security", "events", p] as const;
export const whitelistQueryKey = () => ["admin", "security", "whitelist"] as const;
export const metricsQueryKey = (days: number) => ["admin", "security", "metrics", days] as const;

const noRetry403 = (count: number, err: unknown) => {
  if (isAppApiError(err) && (err.httpStatus === 403 || err.httpStatus === 404)) return false;
  return count < 2;
};

export function useBlockedIpsQuery(params: BlockedListParams) {
  return useQuery({
    queryKey: blockedQueryKey(params),
    queryFn: () => fetchBlockedIps(params),
    staleTime: 10_000,
    retry: noRetry403,
  });
}

export function useSecurityEventsQuery(params: EventsListParams) {
  return useQuery({
    queryKey: eventsQueryKey(params),
    queryFn: () => fetchSecurityEvents(params),
    staleTime: 10_000,
    retry: noRetry403,
  });
}

export function useWhitelistQuery() {
  return useQuery({
    queryKey: whitelistQueryKey(),
    queryFn: fetchWhitelist,
    staleTime: 15_000,
    retry: noRetry403,
  });
}

export function useSecurityMetricsQuery(days: number) {
  return useQuery({
    queryKey: metricsQueryKey(days),
    queryFn: () => fetchSecurityMetrics(days),
    staleTime: 30_000,
    retry: noRetry403,
  });
}

export function useUnblockIpMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: unblockIp,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["admin", "security"] });
    },
  });
}

export function useAddWhitelistMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ ip, comment }: { ip: string; comment: string }) => addWhitelist(ip, comment),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: whitelistQueryKey() });
    },
  });
}

export function useDeleteWhitelistMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: deleteWhitelist,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: whitelistQueryKey() });
    },
  });
}
