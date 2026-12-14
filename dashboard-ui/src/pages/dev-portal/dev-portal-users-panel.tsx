import { useCallback, useEffect, useState } from "react";

import {
  createDevPortalClientUser,
  deleteDevPortalClientUser,
  fetchDevPortalClientUsers,
  type DevPortalUserRow,
} from "@/features/dev-portal/dev-portal-api";
import { getErrorMessage } from "@/shared/api/api-error";
import { Button } from "@/shared/ui/button";
import { Card } from "@/shared/ui/card";
import { Input } from "@/shared/ui/input";
import { InlineError } from "@/shared/ui/status-blocks";
import { devPortalFieldLabelClass } from "@/pages/dev-portal/dev-portal-shell";

type Props = {
  clientId: string;
  tenantId: string;
};

export function DevPortalUsersPanel({ clientId, tenantId }: Props) {
  const [users, setUsers] = useState<DevPortalUserRow[]>([]);
  const [search, setSearch] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const reload = useCallback(async () => {
    setError(null);
    try {
      const rows = await fetchDevPortalClientUsers(clientId, search.trim() || undefined);
      setUsers(rows);
    } catch (e) {
      setError(getErrorMessage(e));
    }
  }, [clientId, search]);

  useEffect(() => {
    void reload();
  }, [reload]);

  async function onCreate(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await createDevPortalClientUser(clientId, {
        email: email.trim(),
        password,
        email_verified: true,
      });
      setEmail("");
      setPassword("");
      await reload();
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function onDelete(user: DevPortalUserRow) {
    if (!window.confirm(`Delete user ${user.email}?`)) return;
    setBusy(true);
    setError(null);
    try {
      await deleteDevPortalClientUser(clientId, user.id);
      await reload();
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function copyTenantId() {
    try {
      await navigator.clipboard.writeText(tenantId);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  }

  return (
    <Card className="space-y-4 p-4 text-slate-800 dark:text-slate-200">
      <div>
        <p className="font-medium text-slate-900 dark:text-slate-100">Tenant & test users</p>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Tenant is fixed for this dev key. Test users skip email verification and forced Authenticator
          setup on login. For local iframe testing set client MFA policy to <strong>off</strong> below.
        </p>
      </div>

      <div className="flex flex-wrap items-end gap-2">
        <div className="min-w-0 flex-1">
          <label className={devPortalFieldLabelClass}>TENANT_ID</label>
          <Input readOnly value={tenantId} className="font-mono text-xs" />
        </div>
        <Button type="button" variant="outline" onClick={() => void copyTenantId()}>
          {copied ? "Copied" : "Copy"}
        </Button>
      </div>

      <form className="grid gap-3 sm:grid-cols-2" onSubmit={onCreate}>
        <div>
          <label className={devPortalFieldLabelClass}>New user email</label>
          <Input
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="dev@example.com"
            required
          />
        </div>
        <div>
          <label className={devPortalFieldLabelClass}>Password (min 10 chars)</label>
          <Input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            minLength={10}
            required
          />
        </div>
        <div className="sm:col-span-2 flex flex-wrap gap-2">
          <Button type="submit" disabled={busy}>
            Create test user
          </Button>
          <Button type="button" variant="outline" disabled={busy} onClick={() => void reload()}>
            Refresh list
          </Button>
        </div>
      </form>

      <div>
        <label className={devPortalFieldLabelClass}>Filter by email</label>
        <Input
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search…"
        />
      </div>

      {error && <InlineError message={error} title="Users" />}

      {users.length === 0 ? (
        <p className="text-sm text-slate-600 dark:text-slate-400">
          No users for this client yet. Create one above or register via embedded login.
        </p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-700">
                <th className="py-2 pr-3">Email</th>
                <th className="py-2 pr-3">Verified</th>
                <th className="py-2 pr-3">Created</th>
                <th className="py-2">Actions</th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.id} className="border-b border-slate-100 dark:border-slate-800">
                  <td className="py-2 pr-3 font-mono text-xs">{u.email}</td>
                  <td className="py-2 pr-3">{u.email_verified ? "yes" : "no"}</td>
                  <td className="py-2 pr-3 text-xs text-slate-500">
                    {u.created_at ? new Date(u.created_at).toLocaleString() : "—"}
                  </td>
                  <td className="py-2">
                    <Button
                      type="button"
                      variant="outline"
                      disabled={busy}
                      onClick={() => void onDelete(u)}
                    >
                      Delete
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}
