import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";

import type { IpTrafficOrder, IpTrafficSort } from "@/features/ip-access/ip-access-api";
import { useIpAccessStatsQuery } from "@/features/ip-access/use-ip-access-query";
import { getErrorMessage, isAppApiError } from "@/shared/api/api-error";
import { Button } from "@/shared/ui/button";
import { Input } from "@/shared/ui/input";
import { EmptyState, InlineError, ListSkeleton } from "@/shared/ui/status-blocks";
import { IpTrafficTable } from "@/widgets/ip-traffic-table/ip-traffic-table";

const DEFAULT_SORT: IpTrafficSort = "last_seen_at";
const DEFAULT_ORDER: IpTrafficOrder = "desc";

export function IpTrafficPage() {
  const { t } = useTranslation("admin");
  const { t: tCommon } = useTranslation("common");
  const [pageStr, setPageStr] = useState("1");
  const [limitStr, setLimitStr] = useState("50");
  const [search, setSearch] = useState("");
  const [debouncedQ, setDebouncedQ] = useState("");
  const [trafficClass, setTrafficClass] = useState<"" | "client" | "external">("");
  const [since, setSince] = useState("");
  const [until, setUntil] = useState("");
  const [sort, setSort] = useState<IpTrafficSort>(DEFAULT_SORT);
  const [order, setOrder] = useState<IpTrafficOrder>(DEFAULT_ORDER);

  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedQ(search.trim()), 300);
    return () => window.clearTimeout(t);
  }, [search]);

  const page = Math.max(1, Number.parseInt(pageStr, 10) || 1);
  const limit = Math.min(200, Math.max(1, Number.parseInt(limitStr, 10) || 50));

  const params = useMemo(
    () => ({
      page,
      limit,
      q: debouncedQ || undefined,
      traffic_class: trafficClass || undefined,
      sort,
      order,
      since: since ? new Date(since).toISOString() : undefined,
      until: until ? new Date(until).toISOString() : undefined,
    }),
    [page, limit, debouncedQ, trafficClass, sort, order, since, until],
  );

  const { data, isLoading, error, isError, refetch, isFetching } = useIpAccessStatsQuery(params);

  const forbidden = isAppApiError(error) && error.httpStatus === 403;

  const handleColumnSort = useCallback((key: IpTrafficSort) => {
    setPageStr("1");
    if (sort === key) {
      setOrder((o) => (o === "asc" ? "desc" : "asc"));
    } else {
      setSort(key);
      setOrder(
        key === "last_seen_at" || key === "avg_per_day" || key === "inbound_requests" ? "desc" : "asc",
      );
    }
  }, [sort]);

  return (
    <div className="space-y-4">
      <h2 className="text-lg font-semibold">{t("ipTraffic.title")}</h2>

      <p className="text-sm text-slate-600 dark:text-slate-400">
        Per-peer HTTP aggregates: client inbound requests/bytes and response egress; external outbound HTTP
        (e.g. OIDC metadata). Requires migration{" "}
        <code className="rounded bg-slate-100 px-1 py-0.5 text-xs dark:bg-slate-800">0023_ip_traffic_stats</code>{" "}
        and deployment global admin.
      </p>

      <div className="flex flex-col gap-3 lg:flex-row lg:flex-wrap lg:items-end">
        <div className="min-w-[200px] flex-1">
          <label className="mb-1 block text-xs text-slate-500" htmlFor="ip-search">
            {t("ipTraffic.searchPeer")}
          </label>
          <Input
            id="ip-search"
            type="search"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPageStr("1");
            }}
            placeholder="e.g. 192.168 or github"
          />
        </div>
        <div>
          <label className="mb-1 block text-xs text-slate-500" htmlFor="ip-class">
            {t("ipTraffic.type")}
          </label>
          <select
            id="ip-class"
            className="flex h-9 min-w-[160px] rounded-md border border-slate-200 bg-white px-2 text-sm dark:border-slate-700 dark:bg-slate-900"
            value={trafficClass}
            onChange={(e) => {
              setTrafficClass(e.target.value as "" | "client" | "external");
              setPageStr("1");
            }}
          >
            <option value="">{t("ipTraffic.all")}</option>
            <option value="client">{t("ipTraffic.clientTraffic")}</option>
            <option value="external">{t("ipTraffic.externalOutbound")}</option>
          </select>
        </div>
        <div>
          <label className="mb-1 block text-xs text-slate-500" htmlFor="ip-since">
            {t("ipTraffic.lastSeenFrom")}
          </label>
          <Input
            id="ip-since"
            type="datetime-local"
            value={since}
            onChange={(e) => {
              setSince(e.target.value);
              setPageStr("1");
            }}
          />
        </div>
        <div>
          <label className="mb-1 block text-xs text-slate-500" htmlFor="ip-until">
            {t("ipTraffic.lastSeenUntil")}
          </label>
          <Input
            id="ip-until"
            type="datetime-local"
            value={until}
            onChange={(e) => {
              setUntil(e.target.value);
              setPageStr("1");
            }}
          />
        </div>
        <div className="w-20">
          <label className="mb-1 block text-xs text-slate-500" htmlFor="ip-page">
            {t("ipTraffic.page")}
          </label>
          <Input id="ip-page" type="number" min={1} value={pageStr} onChange={(e) => setPageStr(e.target.value)} />
        </div>
        <div className="w-24">
          <label className="mb-1 block text-xs text-slate-500" htmlFor="ip-limit">
            {t("ipTraffic.limit")}
          </label>
          <Input
            id="ip-limit"
            type="number"
            min={1}
            max={200}
            value={limitStr}
            onChange={(e) => setLimitStr(e.target.value)}
          />
        </div>
        <Button type="button" variant="outline" onClick={() => void refetch()}>
          {isFetching ? tCommon("actions.loading") : tCommon("actions.refresh")}
        </Button>
      </div>

      {forbidden && (
        <InlineError
          message="This view is limited to deployment global administrators (AUTH__GLOBAL_ADMIN_USER_IDS / AUTH__AUTH_SERVICE_DEPLOYMENT_ADMINS)."
          title="Access denied"
        />
      )}

      {isError && !forbidden && error && (
        <InlineError message={getErrorMessage(error)} title={t("ipTraffic.loadError")}>
          <Button className="mt-3" variant="outline" type="button" onClick={() => void refetch()}>
            {tCommon("errors.tryAgain")}
          </Button>
        </InlineError>
      )}

      {isLoading && <ListSkeleton rows={5} />}

      {!isError && !isLoading && (data?.data.length ?? 0) === 0 && !forbidden && (
        <EmptyState
          title={t("ipTraffic.empty")}
          description="Traffic appears after HTTP requests hit the API (client rows) or the service calls external HTTP hosts."
        />
      )}

      {!isError && !isLoading && (data?.data.length ?? 0) > 0 && (
        <>
          <p className="text-xs text-slate-500">
            Showing {(data!.meta.page - 1) * data!.meta.limit + 1}–
            {Math.min(data!.meta.page * data!.meta.limit, data!.meta.total)} of {data!.meta.total}
          </p>
          <IpTrafficTable
            rows={data!.data}
            sort={sort}
            order={order}
            onColumnSort={handleColumnSort}
          />
        </>
      )}
    </div>
  );
}
