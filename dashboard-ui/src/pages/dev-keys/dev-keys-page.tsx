import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";

import {
  createDevPortalKey,
  deleteDevPortalKey,
  listDevPortalKeys,
  revokeDevPortalKey,
  type CreateDevPortalKeyResponse,
} from "@/features/dev-portal/dev-portal-admin-api";
import { getErrorMessage } from "@/shared/api/api-error";
import { Button } from "@/shared/ui/button";
import { Input } from "@/shared/ui/input";
import { Modal } from "@/shared/ui/modal";
import { DataTable } from "@/shared/ui/table";
import { InlineError, ListSkeleton } from "@/shared/ui/status-blocks";

export function DevKeysPage() {
  const { t } = useTranslation("admin");
  const { t: tCommon } = useTranslation("common");
  const qc = useQueryClient();
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ["dev-portal-keys"],
    queryFn: listDevPortalKeys,
  });
  const [openCreate, setOpenCreate] = useState(false);
  const [label, setLabel] = useState("");
  const [presetClientId, setPresetClientId] = useState("");
  const [linkClientId, setLinkClientId] = useState("");
  const [created, setCreated] = useState<CreateDevPortalKeyResponse | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const createM = useMutation({
    mutationFn: () =>
      createDevPortalKey({
        label: label.trim() || undefined,
        preset_client_id: presetClientId.trim() || undefined,
        client_id: linkClientId.trim() || undefined,
      }),
    onSuccess: (res) => {
      setCreated(res);
      setOpenCreate(false);
      void qc.invalidateQueries({ queryKey: ["dev-portal-keys"] });
    },
    onError: (e) => setActionError(getErrorMessage(e)),
  });

  const revokeM = useMutation({
    mutationFn: revokeDevPortalKey,
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["dev-portal-keys"] }),
    onError: (e) => setActionError(getErrorMessage(e)),
  });

  const deleteM = useMutation({
    mutationFn: deleteDevPortalKey,
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["dev-portal-keys"] }),
    onError: (e) => setActionError(getErrorMessage(e)),
  });

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Keys for the developer portal on dauth. Link to an existing OAuth client or issue a preset URL segment before the client exists.
        </p>
        <Button type="button" onClick={() => setOpenCreate(true)}>
          {t("devKeys.newKey")}
        </Button>
      </div>

      {actionError && (
        <InlineError message={actionError} title={t("devKeys.actionFailed")}>
          <Button className="mt-3" variant="outline" type="button" onClick={() => setActionError(null)}>
            {tCommon("actions.dismiss")}
          </Button>
        </InlineError>
      )}

      {created && (
        <Modal title={t("devKeys.createdTitle")} onClose={() => setCreated(null)}>
          <p className="mb-2 text-sm text-amber-700 dark:text-amber-300">{created.message}</p>
          <label className="block text-xs font-medium text-slate-500">{t("devKeys.keyShownOnce")}</label>
          <Input readOnly value={created.key} className="mb-3 font-mono text-xs" />
          <label className="block text-xs font-medium text-slate-500">{t("devKeys.dashboardUrl")}</label>
          <Input readOnly value={created.dashboard_url} className="font-mono text-xs" />
        </Modal>
      )}

      {isError && error && (
        <InlineError message={getErrorMessage(error)} title={t("devKeys.loadError")}>
          <Button className="mt-3" variant="outline" type="button" onClick={() => void refetch()}>
            {tCommon("errors.tryAgain")}
          </Button>
        </InlineError>
      )}

      {isLoading && <ListSkeleton rows={4} />}

      {!isLoading && !isError && (
        <DataTable
          data={data ?? []}
          columns={[
            { key: "key_prefix", title: t("devKeys.prefix") },
            { key: "label", title: t("devKeys.label"), render: (r) => r.label ?? "—" },
            { key: "client_id", title: t("devKeys.client"), render: (r) => r.client_id ?? r.preset_client_id ?? "—" },
            { key: "status", title: t("devKeys.status") },
            {
              key: "created_at",
              title: t("devKeys.created"),
              render: (r) => new Date(r.created_at).toLocaleString(),
            },
            {
              key: "id",
              title: t("devKeys.actions"),
              render: (r) => (
                <div className="flex flex-wrap gap-2">
                  {r.status === "active" && (
                    <Button variant="outline" type="button" onClick={() => revokeM.mutate(r.id)}>
                      {t("devKeys.revokeKey")}
                    </Button>
                  )}
                  <Button variant="danger" type="button" onClick={() => deleteM.mutate(r.id)}>
                    {tCommon("actions.delete")}
                  </Button>
                </div>
              ),
            },
          ]}
        />
      )}

      {openCreate && (
        <Modal title={t("devKeys.createTitle")} onClose={() => setOpenCreate(false)}>
          <form
            className="space-y-3"
            onSubmit={(e) => {
              e.preventDefault();
              setActionError(null);
              createM.mutate();
            }}
          >
            <div>
              <label className="text-xs font-medium">{t("devKeys.label")}</label>
              <Input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Team / app name" />
            </div>
            <div>
              <label className="text-xs font-medium">{t("devKeys.linkExistingClient")}</label>
              <Input value={linkClientId} onChange={(e) => setLinkClientId(e.target.value)} placeholder="myapp7010" />
            </div>
            <div>
              <label className="text-xs font-medium">{t("devKeys.presetClientUrl")}</label>
              <Input value={presetClientId} onChange={(e) => setPresetClientId(e.target.value)} placeholder="Used when client not created yet" />
            </div>
            <div className="flex justify-end gap-2">
              <Button variant="outline" type="button" onClick={() => setOpenCreate(false)}>
                {tCommon("actions.cancel")}
              </Button>
              <Button type="submit" disabled={createM.isPending}>
                {createM.isPending ? "…" : t("devKeys.createKey")}
              </Button>
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
}
