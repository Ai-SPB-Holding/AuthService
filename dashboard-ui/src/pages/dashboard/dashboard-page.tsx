import { useCallback, useMemo } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";

import { useAuthStore } from "@/features/auth/auth-store";
import { dashboardStatsKey } from "@/features/dashboard/use-dashboard-stats";
import { useDashboardStats } from "@/features/dashboard/use-dashboard-stats";
import { rbacQueryKey } from "@/features/rbac/use-rbac-query";
import { useSSE } from "@/hooks/use-sse";
import { getErrorMessage } from "@/shared/api/api-error";
import { MinuteSeriesChart } from "@/widgets/dashboard/minute-series-chart";
import { StatsCards } from "@/widgets/stats-cards/stats-cards";
import { Card } from "@/shared/ui/card";
import { Button } from "@/shared/ui/button";
import { InlineError } from "@/shared/ui/status-blocks";

function formatCount(n: number) {
  return n.toLocaleString();
}

export function DashboardPage() {
  const { t } = useTranslation("admin");
  const { t: tCommon } = useTranslation("common");
  const queryClient = useQueryClient();
  const { data, isLoading, isError, error, refetch, isFetching } = useDashboardStats();
  const isDeploymentGlobalAdmin = useAuthStore((s) => s.isDeploymentGlobalAdmin);

  const onSse = useCallback(
    (ev: MessageEvent<string>) => {
      if (String(ev.data ?? "").length > 0) {
        void queryClient.invalidateQueries({ queryKey: ["users"] });
        void queryClient.invalidateQueries({ queryKey: dashboardStatsKey });
        void queryClient.invalidateQueries({ queryKey: rbacQueryKey });
      }
    },
    [queryClient],
  );

  useSSE(onSse);

  const stats = useMemo(() => {
    if (!data) {
      return [
        { label: t("dashboard.users"), value: "—" },
        { label: t("dashboard.oauthClients"), value: "—" },
        { label: t("dashboard.roles"), value: "—" },
        { label: t("dashboard.activeUsers24h"), value: "—" },
        { label: t("dashboard.loginsPerHour"), value: "—" },
        { label: t("dashboard.authErrorsPerHour"), value: "—" },
      ];
    }
    return [
      { label: t("dashboard.users"), value: formatCount(data.user_count) },
      { label: t("dashboard.oauthClients"), value: formatCount(data.oauth_clients_count) },
      { label: t("dashboard.roles"), value: formatCount(data.roles_count) },
      { label: t("dashboard.activeUsers24h"), value: formatCount(data.active_users_24h) },
      { label: t("dashboard.loginsPerHour"), value: formatCount(data.logins_last_hour) },
      { label: t("dashboard.authErrorsPerHour"), value: formatCount(data.auth_failures_last_hour) },
    ];
  }, [data, t]);

  const loginActivity = data?.login_activity ?? [];
  const errorActivity = data?.error_activity ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-slate-500 dark:text-slate-400">
          {isDeploymentGlobalAdmin
            ? t("dashboard.globalMetrics")
            : t("dashboard.tenantMetrics")}
        </p>
        {isFetching && !isLoading && <span className="text-xs text-slate-500">{t("dashboard.updating")}</span>}
      </div>

      {isError && (
        <InlineError title={t("dashboard.loadError")} message={getErrorMessage(error)}>
          <Button className="mt-3" type="button" variant="outline" onClick={() => void refetch()}>
            {tCommon("actions.retry")}
          </Button>
        </InlineError>
      )}

      {isLoading && !isError && (
        <p className="text-sm text-slate-500" role="status">
          {t("dashboard.loading")}
        </p>
      )}

      {!isError && <StatsCards stats={stats} />}

      {!isError && !isLoading && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card className="p-4 sm:p-5">
            <h3 className="mb-4 text-sm font-semibold text-slate-900 dark:text-slate-100">{t("dashboard.loginActivity")}</h3>
            <MinuteSeriesChart
              points={loginActivity}
              total={data?.logins_last_hour ?? 0}
              emptyHint={t("dashboard.noSuccessfulLogins")}
              barClassName="bg-emerald-600 dark:bg-emerald-400"
            />
          </Card>
          <Card className="p-4 sm:p-5">
            <h3 className="mb-4 text-sm font-semibold text-slate-900 dark:text-slate-100">{t("dashboard.errorRate")}</h3>
            <MinuteSeriesChart
              points={errorActivity}
              total={data?.auth_failures_last_hour ?? 0}
              emptyHint={t("dashboard.noFailedLogins")}
              barClassName="bg-rose-600 dark:bg-rose-400"
            />
          </Card>
        </div>
      )}
    </div>
  );
}
