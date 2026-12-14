import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";

import { getErrorMessage } from "@/shared/api/api-error";
import { useRevokeSessionMutation, useSessionsQuery } from "@/features/sessions/use-sessions-query";
import type { SessionRow } from "@/features/sessions/sessions-api";
import { Button } from "@/shared/ui/button";
import { DataTable } from "@/shared/ui/table";
import { EmptyState, InlineError, ListSkeleton } from "@/shared/ui/status-blocks";

function formatWhen(iso: string) {
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export function SessionsPage() {
  const { t } = useTranslation("admin");
  const { t: tCommon } = useTranslation("common");
  const [activeOnly, setActiveOnly] = useState(false);
  const { data, isLoading, error, isError, refetch, isFetching } = useSessionsQuery();
  const revokeM = useRevokeSessionMutation();

  const rows = useMemo(() => {
    const list = data ?? [];
    if (!activeOnly) return list;
    return list.filter((row) => row.is_active);
  }, [data, activeOnly]);

  const revokingId =
    revokeM.isPending && revokeM.variables != null ? String(revokeM.variables) : null;

  return (
    <div className="space-y-4">
      <h2 className="text-lg font-semibold">{t("sessions.title")}</h2>

      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Logical sessions (one row per sign-in / refresh chain). Revoking ends the whole token family.
        </p>
        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-2 text-sm text-slate-600 dark:text-slate-400">
            <input
              type="checkbox"
              checked={activeOnly}
              onChange={(e) => setActiveOnly(e.target.checked)}
              className="rounded border-slate-300 dark:border-slate-600"
            />
            {t("sessions.activeOnly")}
          </label>
          <Button type="button" variant="outline" onClick={() => void refetch()}>
            {isFetching ? t("sessions.refreshing") : tCommon("actions.refresh")}
          </Button>
        </div>
      </div>

      {isError && error && (
        <InlineError message={getErrorMessage(error)} title={t("sessions.loadError")}>
          <Button className="mt-3" variant="outline" type="button" onClick={() => void refetch()}>
            {tCommon("errors.tryAgain")}
          </Button>
        </InlineError>
      )}

      {isLoading && <ListSkeleton rows={5} />}

      {!isError && !isLoading && rows.length === 0 && (
        <EmptyState
          title={activeOnly ? t("sessions.noActive") : t("sessions.empty")}
          description={
            activeOnly
              ? "Turn off “Active only” to see revoked or expired sessions."
              : "Sessions appear after users obtain refresh tokens."
          }
        />
      )}

      {!isError && !isLoading && rows.length > 0 && (
        <DataTable<SessionRow>
          data={rows}
          columns={[
            { key: "user_email", title: t("sessions.user"), render: (row) => row.user_email ?? row.user_id },
            {
              key: "created_at",
              title: t("sessions.startedAt"),
              render: (row) => <span className="whitespace-nowrap">{formatWhen(row.created_at)}</span>,
            },
            {
              key: "expires_at",
              title: t("sessions.expires"),
              render: (row) => <span className="whitespace-nowrap">{formatWhen(row.expires_at)}</span>,
            },
            {
              key: "rotation_count",
              title: t("sessions.rotations"),
              render: (row) => (row.rotation_count > 1 ? String(row.rotation_count) : "—"),
            },
            {
              key: "revoked",
              title: t("sessions.revoked"),
              render: (row) => (row.revoked ? tCommon("status.yes") : tCommon("status.no")),
            },
            {
              key: "is_active",
              title: t("sessions.active"),
              render: (row) => (row.is_active ? tCommon("status.yes") : tCommon("status.no")),
            },
            {
              key: "id",
              title: t("sessions.actions"),
              render: (row) => (
                <Button
                  type="button"
                  variant="outline"
                  disabled={!row.is_active || revokingId === row.id}
                  onClick={async () => {
                    if (!row.is_active) return;
                    if (!window.confirm("Revoke this session? The user must sign in again.")) return;
                    try {
                      await revokeM.mutateAsync(row.id);
                    } catch {
                      // api-error is surfaced below
                    }
                  }}
                >
                  {revokingId === row.id ? "…" : t("sessions.revoke")}
                </Button>
              ),
            },
          ]}
        />
      )}

      {revokeM.isError && <p className="text-sm text-red-600">{getErrorMessage(revokeM.error)}</p>}
    </div>
  );
}
