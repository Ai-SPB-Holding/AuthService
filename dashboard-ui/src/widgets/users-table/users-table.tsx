import { memo } from "react";
import { useTranslation } from "react-i18next";

import type { User, UserListOrder, UserListSort } from "@/shared/types/user";
import { DataTable } from "@/shared/ui/table";
import { Button } from "@/shared/ui/button";

function formatRegistered(iso: string | undefined) {
  if (iso == null || iso === "") return "—";
  try {
    return new Date(iso).toLocaleString(undefined, {
      dateStyle: "short",
      timeStyle: "short",
    });
  } catch {
    return iso;
  }
}

function sortIndicator(active: boolean, order: UserListOrder) {
  if (!active) return "↕";
  return order === "asc" ? "↑" : "↓";
}

function UsersTableComponent({
  users,
  onEdit,
  sort,
  order,
  onColumnSort,
}: {
  users: User[];
  onEdit: (user: User) => void;
  sort: UserListSort;
  order: UserListOrder;
  onColumnSort: (key: UserListSort) => void;
}) {
  const { t } = useTranslation("admin");
  const { t: tCommon } = useTranslation("common");
  return (
    <DataTable
      data={users}
      columns={[
        {
          key: "registration_source",
          title: t("users.source"),
          titleContent: (
            <button
              type="button"
              className="inline-flex items-center gap-1 font-medium text-slate-600 hover:text-slate-900 dark:text-slate-200 dark:hover:text-white"
              onClick={() => onColumnSort("registration_source")}
            >
              {t("users.source")} {sortIndicator(sort === "registration_source", order)}
            </button>
          ),
          render: (row) => (
            <span className="font-mono text-xs" title="registration_source at signup">
              {row.registration_source || "—"}
            </span>
          ),
        },
        {
          key: "email",
          title: t("users.email"),
          titleContent: (
            <button
              type="button"
              className="inline-flex items-center gap-1 font-medium text-slate-600 hover:text-slate-900 dark:text-slate-200 dark:hover:text-white"
              onClick={() => onColumnSort("email")}
            >
              {t("users.email")} {sortIndicator(sort === "email", order)}
            </button>
          ),
        },
        {
          key: "created_at",
          title: t("users.registered"),
          titleContent: (
            <button
              type="button"
              className="inline-flex items-center gap-1 font-medium text-slate-600 hover:text-slate-900 dark:text-slate-200 dark:hover:text-white"
              onClick={() => onColumnSort("created_at")}
            >
              {t("users.registered")} {sortIndicator(sort === "created_at", order)}
            </button>
          ),
          render: (row) => formatRegistered(row.created_at),
        },
        {
          key: "tenant_id",
          title: t("users.tenant"),
          titleContent: (
            <button
              type="button"
              className="inline-flex items-center gap-1 font-medium text-slate-600 hover:text-slate-900 dark:text-slate-200 dark:hover:text-white"
              onClick={() => onColumnSort("tenant_id")}
            >
              {t("users.tenant")} {sortIndicator(sort === "tenant_id", order)}
            </button>
          ),
        },
        { key: "is_active", title: tCommon("status.active"), render: (row) => (row.is_active ? tCommon("status.yes") : tCommon("status.no")) },
        {
          key: "email_verified",
          title: t("users.emailOk"),
          render: (row) => (row.email_verified ? tCommon("status.yes") : tCommon("status.no")),
        },
        {
          key: "is_locked",
          title: tCommon("status.locked"),
          render: (row) => (row.is_locked ? tCommon("status.yes") : tCommon("status.no")),
        },
        {
          key: "actions",
          title: t("clients.actions"),
          render: (row) => (
            <Button variant="outline" type="button" onClick={() => onEdit(row)}>
              {tCommon("actions.edit")}
            </Button>
          ),
        },
      ]}
    />
  );
}

export const UsersTable = memo(UsersTableComponent);
