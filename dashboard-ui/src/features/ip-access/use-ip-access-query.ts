import { useQuery } from "@tanstack/react-query";

import { fetchIpAccessStats, type IpAccessStatsParams } from "@/features/ip-access/ip-access-api";
import { isAppApiError } from "@/shared/api/api-error";

export const ipAccessStatsQueryKey = (p: IpAccessStatsParams) => ["admin", "ip-access", "stats", p] as const;

export function useIpAccessStatsQuery(params: IpAccessStatsParams) {
  return useQuery({
    queryKey: ipAccessStatsQueryKey(params),
    queryFn: () => fetchIpAccessStats(params),
    staleTime: 15_000,
    retry: (count, err) => {
      if (isAppApiError(err) && (err.httpStatus === 403 || err.httpStatus === 404 || err.httpStatus === 405)) {
        return false;
      }
      return count < 2;
    },
  });
}
