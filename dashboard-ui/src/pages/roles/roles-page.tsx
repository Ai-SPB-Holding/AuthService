import { useCallback } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";

import { rbacQueryKey, useRbacQuery } from "@/features/rbac/use-rbac-query";
import { useSSE } from "@/hooks/use-sse";
import { getErrorMessage } from "@/shared/api/api-error";
import { Button } from "@/shared/ui/button";
import { Card } from "@/shared/ui/card";
import { DataTable } from "@/shared/ui/table";
import { EmptyState, InlineError, ListSkeleton } from "@/shared/ui/status-blocks";

export function RolesPage() {
  const { t } = useTranslation("admin");
  const { t: tCommon } = useTranslation("common");
  const queryClient = useQueryClient();
  const { data, isLoading, isError, error, refetch, isFetching } = useRbacQuery();

  const onSse = useCallback(
    (ev: MessageEvent<string>) => {
      if (String(ev.data ?? "").length > 0) {
        void queryClient.invalidateQueries({ queryKey: rbacQueryKey });
      }
    },
    [queryClient],
  );

  useSSE(onSse);

  return (
    <div className="space-y-6">
      <p className="text-sm text-slate-500 dark:text-slate-400">
        Roles, permissions, and <strong>role ↔ permission</strong> links for your tenant. Manage assignments via API or database
        (UI editing can be added later).
      </p>
      {isFetching && !isLoading && <p className="text-xs text-slate-500">{tCommon("actions.refresh")}…</p>}

      {isError && (
        <InlineError title={t("roles.loadError")} message={getErrorMessage(error)}>
          <Button className="mt-3" type="button" variant="outline" onClick={() => void refetch()}>
            {tCommon("actions.retry")}
          </Button>
        </InlineError>
      )}

      {isLoading && !isError && <ListSkeleton rows={6} />}

      {!isError && !isLoading && data && (
        <>
          <section>
            <h2 className="mb-2 text-sm font-semibold text-slate-800 dark:text-slate-200">{t("roles.title")}</h2>
            {data.roles.length === 0 ? (
              <EmptyState title={t("roles.emptyRoles")} description="POST /admin/roles" />
            ) : (
              <DataTable
                data={data.roles}
                columns={[
                  { key: "name", title: t("roles.name") },
                  { key: "id", title: t("roles.id") },
                ]}
              />
            )}
          </section>

          <section>
            <h2 className="mb-2 text-sm font-semibold text-slate-800 dark:text-slate-200">{t("roles.permissions")}</h2>
            {data.permissions.length === 0 ? (
              <EmptyState title={t("roles.emptyPermissions")} description="POST /admin/permissions" />
            ) : (
              <DataTable
                data={data.permissions}
                columns={[
                  { key: "name", title: t("roles.name") },
                  { key: "id", title: t("roles.id") },
                ]}
              />
            )}
          </section>

          <section>
            <h2 className="mb-2 text-sm font-semibold text-slate-800 dark:text-slate-200">{t("roles.mapping")}</h2>
            {data.role_permissions.length === 0 ? (
              <Card className="p-4">
                <p className="text-sm text-slate-600 dark:text-slate-400">
                  No <code className="rounded bg-slate-100 px-1 dark:bg-slate-800">role_permissions</code> rows for this tenant. Assign
                  permissions to roles in the database or extend the API to POST links.
                </p>
              </Card>
            ) : (
              <DataTable
                data={data.role_permissions.map((row) => ({ ...row, id: `${row.role_id}-${row.permission_id}` }))}
                columns={[
                  { key: "role_name", title: t("roles.role") },
                  { key: "permission_name", title: t("roles.permission") },
                  { key: "role_id", title: t("roles.roleId") },
                  { key: "permission_id", title: t("roles.permissionId") },
                ]}
              />
            )}
          </section>
        </>
      )}
    </div>
  );
}
