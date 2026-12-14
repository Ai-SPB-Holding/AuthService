import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { useClientsQuery } from "@/features/clients/use-clients-query";
import { useUsersQuery } from "@/features/users/use-users-query";
import {
  createTenant,
  listTenantManagers,
  listTenants,
  setTenantManagers,
  updateTenant,
  tenantManagerPanelUrl,
  type TenantRow,
} from "@/features/tenants/tenants-api";
import { getErrorMessage } from "@/shared/api/api-error";
import {
  DEFAULT_USER_PROFILE_SCHEMA,
  newProfileFieldKey,
  type UserProfileFieldDef,
} from "@/shared/types/user-profile";
import { Button } from "@/shared/ui/button";
import { Card } from "@/shared/ui/card";
import { Input } from "@/shared/ui/input";
import { Modal } from "@/shared/ui/modal";
import { DataTable } from "@/shared/ui/table";
import { EmptyState, InlineError, ListSkeleton } from "@/shared/ui/status-blocks";

export function TenantsPage() {
  const { t } = useTranslation("admin");
  const { t: tCommon } = useTranslation("common");
  const [tenants, setTenants] = useState<TenantRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [newName, setNewName] = useState("");
  const [newDomain, setNewDomain] = useState("");
  const [busy, setBusy] = useState(false);
  const [editTenant, setEditTenant] = useState<TenantRow | null>(null);
  const [editDomain, setEditDomain] = useState("");
  const [schemaTenant, setSchemaTenant] = useState<TenantRow | null>(null);
  const [editSchema, setEditSchema] = useState<UserProfileFieldDef[]>([]);
  const [managersTenant, setManagersTenant] = useState<TenantRow | null>(null);
  const [clientsTenant, setClientsTenant] = useState<TenantRow | null>(null);
  const [managerIds, setManagerIds] = useState<string[]>([]);
  const [copied, setCopied] = useState(false);

  const { data: users = [] } = useUsersQuery({}, "created_at", "desc");
  const { data: allClients = [] } = useClientsQuery();

  const clientsInTenant = useMemo(() => {
    if (!clientsTenant) return [];
    return allClients.filter(
      (c) =>
        c.tenant_id === clientsTenant.id ||
        (c.allowed_tenant_ids?.includes(clientsTenant.id) ?? false),
    );
  }, [allClients, clientsTenant]);

  const reload = useCallback(async () => {
    setError(null);
    setLoading(true);
    try {
      setTenants(await listTenants());
    } catch (e) {
      setError(getErrorMessage(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void reload();
  }, [reload]);

  const tenantUsers = useMemo(() => {
    if (!managersTenant) return [];
    return users.filter((u) => u.tenant_id === managersTenant.id);
  }, [managersTenant, users]);

  async function onCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!newName.trim()) return;
    setBusy(true);
    setError(null);
    try {
      await createTenant(newName.trim(), newDomain.trim() || undefined);
      setNewName("");
      setNewDomain("");
      await reload();
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function openManagers(tenant: TenantRow) {
    setManagersTenant(tenant);
    setError(null);
    try {
      const rows = await listTenantManagers(tenant.id);
      setManagerIds(rows.map((r) => r.user_id));
    } catch (e) {
      setError(getErrorMessage(e));
    }
  }

  async function saveManagers() {
    if (!managersTenant) return;
    setBusy(true);
    setError(null);
    try {
      await setTenantManagers(managersTenant.id, managerIds);
      setManagersTenant(null);
      await reload();
    } catch (e) {
      setError(getErrorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  async function saveDomain() {
    if (!editTenant) return;
    setBusy(true);
    setError(null);
    try {
      await updateTenant(editTenant.id, {
        corporate_mail_domain: editDomain.trim() || null,
      });
      setEditTenant(null);
      await reload();
    } catch (e) {
      setError(getErrorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  async function saveProfileSchema() {
    if (!schemaTenant) return;
    setBusy(true);
    setError(null);
    try {
      await updateTenant(schemaTenant.id, { user_profile_schema: editSchema });
      setSchemaTenant(null);
      await reload();
    } catch (e) {
      setError(getErrorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  async function copyPanelUrl() {
    try {
      await navigator.clipboard.writeText(tenantManagerPanelUrl());
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  }

  if (loading) return <ListSkeleton rows={6} />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">{t("tenants.title")}</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Tenant groups isolate users for OAuth clients and SDK user-admin API. Assign managers here; bind clients to a tenant on{" "}
          <Link to="/clients" className="underline">
            Clients
          </Link>{" "}
          (deployment admin: tenant picker when creating a client). Share the{" "}
          <button type="button" className="underline" onClick={() => void copyPanelUrl()}>
            Tenant Manager Panel
          </button>{" "}
          link ({copied ? "copied" : tenantManagerPanelUrl()}).
        </p>
      </div>

      {error ? <InlineError message={error} /> : null}

      <Card className="space-y-3 p-4">
        <p className="text-sm font-medium">{t("tenants.createTenant")}</p>
        <form className="flex flex-wrap gap-2" onSubmit={(e) => void onCreate(e)}>
          <Input
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            placeholder={t("tenants.name")}
            className="min-w-[220px] flex-1"
          />
          <Input
            value={newDomain}
            onChange={(e) => setNewDomain(e.target.value.replace(/^@+/, ""))}
            placeholder={t("tenants.corporateDomain")}
            className="min-w-[220px] flex-1"
          />
          <Button type="submit" disabled={busy}>
            {tCommon("actions.create")}
          </Button>
        </form>
      </Card>

      {tenants.length === 0 ? (
        <EmptyState title={t("tenants.empty")} description={tCommon("empty.noData")} />
      ) : (
        <DataTable
          data={tenants}
          columns={[
            { key: "name", title: t("tenants.name"), render: (r) => r.name },
            {
              key: "corporate_mail_domain",
              title: t("tenants.mailDomain"),
              render: (r) => r.corporate_mail_domain ? `@${r.corporate_mail_domain}` : "—",
            },
            { key: "id", title: t("tenants.tenantId"), render: (r) => <code className="text-xs">{r.id}</code> },
            { key: "client_count", title: t("tenants.clients"), render: (r) => r.client_count },
            {
              key: "client_actions",
              title: "",
              render: (r) => (
                <Button type="button" variant="outline" onClick={() => setClientsTenant(r)}>
                  {t("tenants.viewClients")}
                </Button>
              ),
            },
            { key: "manager_count", title: t("tenants.managers"), render: (r) => r.manager_count },
            {
              key: "domain_actions",
              title: "",
              render: (r) => (
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => {
                    setEditTenant(r);
                    setEditDomain(r.corporate_mail_domain ?? "");
                  }}
                >
                  {t("tenants.domain")}
                </Button>
              ),
            },
            {
              key: "schema_actions",
              title: "",
              render: (r) => (
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => {
                    setSchemaTenant(r);
                    setEditSchema(r.user_profile_schema?.length ? r.user_profile_schema : [...DEFAULT_USER_PROFILE_SCHEMA]);
                  }}
                >
                  {t("tenants.profileFields")}
                </Button>
              ),
            },
            {
              key: "actions",
              title: "",
              render: (r) => (
                <Button type="button" variant="outline" onClick={() => void openManagers(r)}>
                  {t("tenants.managers")}
                </Button>
              ),
            },
          ]}
        />
      )}

      {schemaTenant ? (
        <Modal title={t("tenants.profileFieldsTitle", { name: schemaTenant.name })} onClose={() => setSchemaTenant(null)}>
          <div className="space-y-4">
            <p className="text-sm text-slate-600 dark:text-slate-400">
              Configure user info fields for Tenant Manager invites. Uncheck &quot;Manager fills&quot; to
              collect the field from the invitee on the invitation page. Email and password stay in
              standard user/credentials columns.
            </p>
            <div className="max-h-80 space-y-3 overflow-y-auto">
              {editSchema.map((field, idx) => (
                <div key={field.key} className="rounded-md border border-slate-200 p-3 dark:border-slate-800">
                  <div className="grid gap-2 sm:grid-cols-2">
                    <Input
                      value={field.label}
                      onChange={(e) =>
                        setEditSchema((prev) =>
                          prev.map((f, i) => (i === idx ? { ...f, label: e.target.value } : f)),
                        )
                      }
                      placeholder={t("tenants.label")}
                    />
                    <Input value={field.key} readOnly className="font-mono text-xs" />
                  </div>
                  <div className="mt-2 flex flex-wrap gap-3 text-sm">
                    <label className="flex items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={field.visible}
                        onChange={(e) =>
                          setEditSchema((prev) =>
                            prev.map((f, i) => (i === idx ? { ...f, visible: e.target.checked } : f)),
                          )
                        }
                      />
                      {t("tenants.visible")}
                    </label>
                    <label className="flex items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={field.manager_fills}
                        onChange={(e) =>
                          setEditSchema((prev) =>
                            prev.map((f, i) => (i === idx ? { ...f, manager_fills: e.target.checked } : f)),
                          )
                        }
                      />
                      {t("tenants.managerFills")}
                    </label>
                    <label className="flex items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={field.required}
                        onChange={(e) =>
                          setEditSchema((prev) =>
                            prev.map((f, i) => (i === idx ? { ...f, required: e.target.checked } : f)),
                          )
                        }
                      />
                      {t("tenants.required")}
                    </label>
                    <Button
                      type="button"
                      variant="ghost"
                      className="text-red-600"
                      onClick={() => setEditSchema((prev) => prev.filter((_, i) => i !== idx))}
                    >
                      Remove
                    </Button>
                  </div>
                </div>
              ))}
            </div>
            <Button
              type="button"
              variant="outline"
              onClick={() =>
                setEditSchema((prev) => [
                  ...prev,
                  {
                    key: newProfileFieldKey(prev),
                    label: t("tenants.newField"),
                    field_type: "string",
                    required: false,
                    visible: true,
                    manager_fills: true,
                  },
                ])
              }
            >
              {t("tenants.addField")}
            </Button>
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" onClick={() => setSchemaTenant(null)}>
                {tCommon("actions.cancel")}
              </Button>
              <Button type="button" disabled={busy} onClick={() => void saveProfileSchema()}>
                {tCommon("actions.save")}
              </Button>
            </div>
          </div>
        </Modal>
      ) : null}

      {editTenant ? (
        <Modal title={t("tenants.mailDomainTitle", { name: editTenant.name })} onClose={() => setEditTenant(null)}>
          <div className="space-y-4">
            <p className="text-sm text-slate-600 dark:text-slate-400">
              Used by Tenant Manager for corporate email invites (local-part + @{editDomain || "domain"}).
            </p>
            <Input
              value={editDomain}
              onChange={(e) => setEditDomain(e.target.value.replace(/^@+/, ""))}
              placeholder="company.com"
            />
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" onClick={() => setEditTenant(null)}>
                {tCommon("actions.cancel")}
              </Button>
              <Button type="button" disabled={busy} onClick={() => void saveDomain()}>
                {tCommon("actions.save")}
              </Button>
            </div>
          </div>
        </Modal>
      ) : null}

      {clientsTenant ? (
        <Modal title={t("tenants.clientsTitle", { name: clientsTenant.name })} onClose={() => setClientsTenant(null)}>
          <div className="space-y-4">
            <p className="text-sm text-slate-600 dark:text-slate-400">
              OAuth clients in this tenant. To attach a new client, create one on{" "}
              <Link to="/clients" className="underline">
                Clients
              </Link>{" "}
              and select this tenant (or leave empty to auto-create a dedicated tenant).
            </p>
            {clientsInTenant.length === 0 ? (
              <p className="text-sm text-slate-500">{t("tenants.noClientsLinked")}</p>
            ) : (
              <ul className="space-y-2 text-sm">
                {clientsInTenant.map((c) => (
                  <li key={c.id} className="rounded-md border border-slate-200 px-3 py-2 dark:border-slate-800">
                    <span className="font-medium">{c.client_id}</span>
                    <span className="ml-2 text-xs text-slate-500">{c.client_type}</span>
                  </li>
                ))}
              </ul>
            )}
            <div className="flex justify-end">
              <Button type="button" variant="outline" onClick={() => setClientsTenant(null)}>
                {tCommon("actions.close")}
              </Button>
            </div>
          </div>
        </Modal>
      ) : null}

      {managersTenant ? (
        <Modal
          title={t("tenants.managersTitle", { name: managersTenant.name })}
          onClose={() => setManagersTenant(null)}
        >
        <div className="space-y-4">
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Selected users can log in at{" "}
            <code className="text-xs">{tenantManagerPanelUrl()}</code> and manage users in this tenant.
          </p>
          <div className="max-h-64 space-y-2 overflow-y-auto">
            {tenantUsers.map((u) => {
              const checked = managerIds.includes(u.id);
              return (
                <label key={u.id} className="flex items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() =>
                      setManagerIds((prev) =>
                        checked ? prev.filter((id) => id !== u.id) : [...prev, u.id],
                      )
                    }
                  />
                  {u.email}
                </label>
              );
            })}
            {tenantUsers.length === 0 ? (
              <p className="text-sm text-slate-500">{t("tenants.noUsers")}</p>
            ) : null}
          </div>
          <div className="flex justify-end gap-2">
            <Button type="button" variant="outline" onClick={() => setManagersTenant(null)}>
              {tCommon("actions.cancel")}
            </Button>
            <Button type="button" disabled={busy} onClick={() => void saveManagers()}>
              {tCommon("actions.save")}
            </Button>
          </div>
        </div>
        </Modal>
      ) : null}
    </div>
  );
}
