import { useQuery } from "@tanstack/react-query";

import { listTenants } from "@/features/tenants/tenants-api";
import { isAppApiError } from "@/shared/api/api-error";

export const tenantsQueryKey = ["admin", "tenants", "list"] as const;

export function useTenantsQuery(enabled = true) {
  return useQuery({
    queryKey: tenantsQueryKey,
    queryFn: listTenants,
    staleTime: 30_000,
    enabled,
    retry: (count, err) => {
      if (isAppApiError(err) && (err.httpStatus === 403 || err.httpStatus === 404)) {
        return false;
      }
      return count < 2;
    },
  });
}
