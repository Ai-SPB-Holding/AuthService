import { useRef, useState } from "react";

import {
  exportDevPortalClient,
  fetchDevPortalClient,
  importDevPortalClientConfig,
} from "@/features/dev-portal/dev-portal-api";
import {
  downloadJsonFile,
  exportFilename,
  parseClientExportFile,
  summarizeExportEntry,
} from "@/features/clients/client-export-utils";
import { getErrorMessage } from "@/shared/api/api-error";
import type { ClientExportEntry } from "@/shared/types/client-export";
import type { OAuthClientRow } from "@/shared/types/oauth-client";
import { Button } from "@/shared/ui/button";
import { Card } from "@/shared/ui/card";
import { InlineError } from "@/shared/ui/status-blocks";
import { Modal } from "@/shared/ui/modal";

type Props = {
  clientId: string;
  onImported: (row: OAuthClientRow) => void;
};

export function DevPortalConfigJson({ clientId, onImported }: Props) {
  const importInputRef = useRef<HTMLInputElement>(null);
  const [exportBusy, setExportBusy] = useState(false);
  const [importBusy, setImportBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [importPreview, setImportPreview] = useState<ClientExportEntry | null>(null);

  async function onExport() {
    setExportBusy(true);
    setError(null);
    try {
      const bundle = await exportDevPortalClient(clientId);
      downloadJsonFile(exportFilename(`client-${clientId}`), bundle);
    } catch (e) {
      setError(getErrorMessage(e));
    } finally {
      setExportBusy(false);
    }
  }

  async function onConfirmImport() {
    if (!importPreview) return;
    setImportBusy(true);
    setError(null);
    try {
      await importDevPortalClientConfig(clientId, importPreview);
      const row = await fetchDevPortalClient(clientId);
      onImported(row);
      setImportPreview(null);
    } catch (e) {
      setError(getErrorMessage(e));
    } finally {
      setImportBusy(false);
    }
  }

  return (
    <>
      <Card className="space-y-3 p-4 text-slate-800 dark:text-slate-200">
        <p className="font-medium text-slate-900 dark:text-slate-100">Configuration JSON</p>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Export or import OAuth client settings (same format as the admin dashboard). Import updates this
          client only; <code className="text-xs">client_id</code> in the file must match{" "}
          <code className="font-mono text-xs">{clientId}</code>.
        </p>
        {error && <InlineError message={error} title="Import / export failed" />}
        <div className="flex flex-wrap gap-2">
          <Button type="button" variant="outline" disabled={exportBusy} onClick={() => void onExport()}>
            {exportBusy ? "Exporting…" : "Export JSON"}
          </Button>
          <Button type="button" variant="outline" onClick={() => importInputRef.current?.click()}>
            Import JSON
          </Button>
          <input
            ref={importInputRef}
            type="file"
            accept="application/json,.json"
            className="hidden"
            onChange={async (e) => {
              const file = e.target.files?.[0];
              e.target.value = "";
              if (!file) return;
              setError(null);
              try {
                const text = await file.text();
                const parsed = parseClientExportFile(JSON.parse(text) as unknown);
                const entry = parsed[0];
                if (entry.client_id.trim() !== clientId) {
                  throw new Error(
                    `client_id in file is "${entry.client_id}" but this portal session is for "${clientId}"`,
                  );
                }
                setImportPreview(entry);
              } catch (err) {
                setError(err instanceof Error ? err.message : "Could not read import file");
              }
            }}
          />
        </div>
      </Card>

      {importPreview && (
        <Modal title="Import configuration" onClose={() => setImportPreview(null)}>
          <p className="mb-2 text-sm text-slate-600 dark:text-slate-400">
            The following settings will be applied to <span className="font-mono">{clientId}</span>:
          </p>
          <pre className="mb-4 max-h-48 overflow-auto rounded bg-slate-100 p-3 text-xs dark:bg-slate-900">
            {summarizeExportEntry(importPreview)}
          </pre>
          <div className="flex justify-end gap-2">
            <Button type="button" variant="outline" onClick={() => setImportPreview(null)}>
              Cancel
            </Button>
            <Button type="button" disabled={importBusy} onClick={() => void onConfirmImport()}>
              {importBusy ? "Importing…" : "Apply import"}
            </Button>
          </div>
        </Modal>
      )}
    </>
  );
}
