import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";

import {
  useAddWhitelistMutation,
  useBlockedIpsQuery,
  useDeleteWhitelistMutation,
  useSecurityEventsQuery,
  useSecurityMetricsQuery,
  useUnblockIpMutation,
  useWhitelistQuery,
} from "@/features/security/use-security-queries";
import { getErrorMessage, isAppApiError } from "@/shared/api/api-error";
import { Button } from "@/shared/ui/button";
import { Input } from "@/shared/ui/input";
import { EmptyState, InlineError, ListSkeleton } from "@/shared/ui/status-blocks";

export function SecurityPage() {
  const { t } = useTranslation("admin");
  const { t: tCommon } = useTranslation("common");
  const [blockedPage, setBlockedPage] = useState("1");
  const [blockedQ, setBlockedQ] = useState("");
  const [debouncedBlockedQ, setDebouncedBlockedQ] = useState("");
  const [blockedStatus, setBlockedStatus] = useState("active");
  const [eventsPage, setEventsPage] = useState("1");
  const [eventsIp, setEventsIp] = useState("");
  const [debouncedEventsIp, setDebouncedEventsIp] = useState("");
  const [eventType, setEventType] = useState("");
  const [wlIp, setWlIp] = useState("");
  const [wlComment, setWlComment] = useState("");

  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedBlockedQ(blockedQ.trim()), 300);
    return () => window.clearTimeout(t);
  }, [blockedQ]);

  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedEventsIp(eventsIp.trim()), 300);
    return () => window.clearTimeout(t);
  }, [eventsIp]);

  const blockedParams = useMemo(
    () => ({
      page: Math.max(1, Number.parseInt(blockedPage, 10) || 1),
      limit: 50,
      status: blockedStatus || undefined,
      q: debouncedBlockedQ || undefined,
      sort: "blocked_at",
      order: "desc" as const,
    }),
    [blockedPage, blockedStatus, debouncedBlockedQ],
  );

  const eventsParams = useMemo(
    () => ({
      page: Math.max(1, Number.parseInt(eventsPage, 10) || 1),
      limit: 50,
      ip: debouncedEventsIp || undefined,
      event_type: eventType.trim() || undefined,
    }),
    [eventsPage, debouncedEventsIp, eventType],
  );

  const blocked = useBlockedIpsQuery(blockedParams);
  const events = useSecurityEventsQuery(eventsParams);
  const whitelist = useWhitelistQuery();
  const metrics = useSecurityMetricsQuery(7);
  const unblock = useUnblockIpMutation();
  const addWl = useAddWhitelistMutation();
  const delWl = useDeleteWhitelistMutation();

  const forbidden =
    (isAppApiError(blocked.error) && blocked.error.httpStatus === 403) ||
    (isAppApiError(events.error) && events.error.httpStatus === 403);

  const handleUnblock = useCallback(
    (id: string) => {
      if (!window.confirm(t("security.unblockConfirm"))) return;
      unblock.mutate(id);
    },
    [t, unblock],
  );

  const handleAddWhitelist = useCallback(() => {
    const ip = wlIp.trim();
    if (!ip) return;
    addWl.mutate({ ip, comment: wlComment.trim() }, { onSuccess: () => { setWlIp(""); setWlComment(""); } });
  }, [addWl, wlIp, wlComment]);

  return (
    <div className="space-y-8">
      <div>
        <h2 className="text-lg font-semibold">{t("security.title")}</h2>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Blocked IPs, audit events, and operator whitelist. Requires migration{" "}
          <code className="rounded bg-slate-100 px-1 py-0.5 text-xs dark:bg-slate-800">0024_security_antiddos</code>{" "}
          and <code className="text-xs">AUTH__GLOBAL_ADMIN_USER_IDS</code>.
        </p>
      </div>

      {forbidden && (
        <InlineError message="Access denied — add your user UUID to AUTH__GLOBAL_ADMIN_USER_IDS on the API." />
      )}

      <section className="space-y-3">
        <h3 className="text-base font-medium">{t("security.metrics")}</h3>
        {metrics.isLoading && <ListSkeleton rows={3} />}
        {metrics.isError && !forbidden && <InlineError message={getErrorMessage(metrics.error)} />}
        {metrics.data && (
          <div className="grid gap-4 md:grid-cols-2">
            <div className="overflow-x-auto rounded-md border border-slate-200 dark:border-slate-700">
              <table className="min-w-full text-sm">
                <thead>
                  <tr className="border-b bg-slate-50 dark:bg-slate-900">
                    <th className="px-3 py-2 text-left">{t("security.hourUtc")}</th>
                    <th className="px-3 py-2 text-right">{t("security.events")}</th>
                  </tr>
                </thead>
                <tbody>
                  {metrics.data.events_by_hour.length === 0 ? (
                    <tr>
                      <td colSpan={2} className="px-3 py-4 text-slate-500">
                        {t("security.noEventsRange")}
                      </td>
                    </tr>
                  ) : (
                    metrics.data.events_by_hour.map((b) => (
                      <tr key={b.hour} className="border-b border-slate-100 dark:border-slate-800">
                        <td className="px-3 py-2">{new Date(b.hour).toLocaleString()}</td>
                        <td className="px-3 py-2 text-right">{b.count}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
            <div className="space-y-3 text-sm">
              <div>
                <p className="font-medium">Top event types</p>
                <ul className="mt-1 list-inside list-disc text-slate-600 dark:text-slate-400">
                  {metrics.data.top_event_types.map((t) => (
                    <li key={t.name}>
                      {t.name}: {t.count}
                    </li>
                  ))}
                </ul>
              </div>
              <div>
                <p className="font-medium">Top blocked IPs</p>
                <ul className="mt-1 list-inside list-disc text-slate-600 dark:text-slate-400">
                  {metrics.data.top_blocked_ips.map((t) => (
                    <li key={t.name}>
                      {t.name}: {t.count}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        )}
      </section>

      <section className="space-y-3">
        <h3 className="text-base font-medium">{t("security.blockedIps")}</h3>
        <div className="flex flex-wrap gap-3">
          <Input
            placeholder={t("security.searchIp")}
            value={blockedQ}
            onChange={(e) => { setBlockedQ(e.target.value); setBlockedPage("1"); }}
            className="max-w-xs"
          />
          <select
            className="rounded-md border border-slate-300 bg-white px-2 py-2 text-sm dark:border-slate-600 dark:bg-slate-900"
            value={blockedStatus}
            onChange={(e) => { setBlockedStatus(e.target.value); setBlockedPage("1"); }}
          >
            <option value="active">active</option>
            <option value="expired">expired</option>
            <option value="manual_unblock">manual_unblock</option>
            <option value="">all</option>
          </select>
        </div>
        {blocked.isLoading && <ListSkeleton rows={5} />}
        {blocked.isError && !forbidden && <InlineError message={getErrorMessage(blocked.error)} />}
        {blocked.data?.data.length === 0 && !blocked.isLoading && <EmptyState title={t("security.noBlockedIps")} />}
        {blocked.data && blocked.data.data.length > 0 && (
          <div className="overflow-x-auto rounded-md border border-slate-200 dark:border-slate-700">
            <table className="min-w-full text-sm">
              <thead>
                <tr className="border-b bg-slate-50 dark:bg-slate-900">
                  <th className="px-3 py-2 text-left">IP</th>
                  <th className="px-3 py-2 text-right">{t("security.score")}</th>
                  <th className="px-3 py-2 text-left">{t("devKeys.status")}</th>
                  <th className="px-3 py-2 text-left">{t("security.reason")}</th>
                  <th className="px-3 py-2 text-left">{t("security.blockedIps")}</th>
                  <th className="px-3 py-2 text-left">{t("security.expires")}</th>
                  <th className="px-3 py-2" />
                </tr>
              </thead>
              <tbody>
                {blocked.data.data.map((row) => (
                  <tr key={row.id} className="border-b border-slate-100 dark:border-slate-800">
                    <td className="px-3 py-2 font-mono text-xs">{row.ip}</td>
                    <td className="px-3 py-2 text-right">{row.threat_score}</td>
                    <td className="px-3 py-2">{row.status}</td>
                    <td className="max-w-[200px] truncate px-3 py-2" title={row.reason}>
                      {row.reason}
                    </td>
                    <td className="px-3 py-2">{new Date(row.blocked_at).toLocaleString()}</td>
                    <td className="px-3 py-2">
                      {row.expires_at ? new Date(row.expires_at).toLocaleString() : "—"}
                    </td>
                    <td className="px-3 py-2">
                      {row.status === "active" && (
                        <Button
                          variant="outline"
                          disabled={unblock.isPending}
                          onClick={() => handleUnblock(row.id)}
                        >
                          {t("security.unblock")}
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {blocked.data && blocked.data.meta.total > blocked.data.meta.limit && (
          <div className="flex gap-2">
            <Button
              variant="outline"
              disabled={blockedParams.page <= 1}
              onClick={() => setBlockedPage(String(blockedParams.page - 1))}
            >
              {t("security.previous")}
            </Button>
            <span className="self-center text-sm text-slate-500">
              {t("ipTraffic.page")} {blocked.data.meta.page} / {Math.ceil(blocked.data.meta.total / blocked.data.meta.limit)}
            </span>
            <Button
              variant="outline"
              disabled={blockedParams.page * blocked.data.meta.limit >= blocked.data.meta.total}
              onClick={() => setBlockedPage(String(blockedParams.page + 1))}
            >
              {t("security.next")}
            </Button>
          </div>
        )}
      </section>

      <section className="space-y-3">
        <h3 className="text-base font-medium">{t("security.securityEvents")}</h3>
        <div className="flex flex-wrap gap-3">
          <Input
            placeholder={t("security.filterByIp")}
            value={eventsIp}
            onChange={(e) => { setEventsIp(e.target.value); setEventsPage("1"); }}
            className="max-w-xs"
          />
          <Input
            placeholder={t("security.eventType")}
            value={eventType}
            onChange={(e) => { setEventType(e.target.value); setEventsPage("1"); }}
            className="max-w-xs"
          />
        </div>
        {events.isLoading && <ListSkeleton rows={5} />}
        {events.isError && !forbidden && <InlineError message={getErrorMessage(events.error)} />}
        {events.data?.data.length === 0 && !events.isLoading && <EmptyState title={t("security.noEvents")} />}
        {events.data && events.data.data.length > 0 && (
          <div className="overflow-x-auto rounded-md border border-slate-200 dark:border-slate-700">
            <table className="min-w-full text-sm">
              <thead>
                <tr className="border-b bg-slate-50 dark:bg-slate-900">
                  <th className="px-3 py-2 text-left">{t("security.time")}</th>
                  <th className="px-3 py-2 text-left">IP</th>
                  <th className="px-3 py-2 text-left">{t("security.eventType")}</th>
                  <th className="px-3 py-2 text-left">{t("security.severity")}</th>
                  <th className="px-3 py-2 text-left">{t("security.description")}</th>
                </tr>
              </thead>
              <tbody>
                {events.data.data.map((row) => (
                  <tr key={row.id} className="border-b border-slate-100 dark:border-slate-800">
                    <td className="px-3 py-2 whitespace-nowrap">{new Date(row.created_at).toLocaleString()}</td>
                    <td className="px-3 py-2 font-mono text-xs">{row.ip}</td>
                    <td className="px-3 py-2">{row.event_type}</td>
                    <td className="px-3 py-2">{row.severity}</td>
                    <td className="max-w-md truncate px-3 py-2" title={row.description}>
                      {row.description}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="space-y-3">
        <h3 className="text-base font-medium">{t("security.whitelist")}</h3>
        <div className="flex flex-wrap items-end gap-2">
          <div>
            <label className="mb-1 block text-xs text-slate-500">IP</label>
            <Input value={wlIp} onChange={(e) => setWlIp(e.target.value)} placeholder="203.0.113.1" />
          </div>
          <div className="min-w-[200px] flex-1">
            <label className="mb-1 block text-xs text-slate-500">{t("security.comment")}</label>
            <Input value={wlComment} onChange={(e) => setWlComment(e.target.value)} />
          </div>
          <Button onClick={handleAddWhitelist} disabled={addWl.isPending || !wlIp.trim()}>
            {tCommon("actions.create")}
          </Button>
        </div>
        {whitelist.isLoading && <ListSkeleton rows={3} />}
        {whitelist.data?.data.length === 0 && !whitelist.isLoading && <EmptyState title={t("security.emptyWhitelist")} />}
        {whitelist.data && whitelist.data.data.length > 0 && (
          <ul className="divide-y rounded-md border border-slate-200 dark:border-slate-700">
            {whitelist.data.data.map((row) => (
              <li key={row.id} className="flex items-center justify-between gap-2 px-3 py-2 text-sm">
                <span>
                  <span className="font-mono">{row.ip}</span>
                  {row.comment ? ` — ${row.comment}` : ""}
                </span>
                <Button
                  variant="ghost"
                  disabled={delWl.isPending}
                  onClick={() => delWl.mutate(row.id)}
                >
                  {tCommon("actions.remove")}
                </Button>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
