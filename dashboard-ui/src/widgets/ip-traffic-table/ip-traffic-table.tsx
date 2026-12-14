import type { IpTrafficOrder, IpTrafficRow, IpTrafficSort } from "@/features/ip-access/ip-access-api";
import { DataTable } from "@/shared/ui/table";

function formatWhen(iso: string) {
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

function formatBytes(n: number) {
  if (n <= 0) return "0";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function formatAvg(n: number) {
  if (!Number.isFinite(n)) return "—";
  return n < 10 ? n.toFixed(2) : n.toFixed(1);
}

function sortIndicator(active: boolean, order: IpTrafficOrder) {
  if (!active) return "↕";
  return order === "asc" ? "↑" : "↓";
}

function dashExternal(row: IpTrafficRow, value: string) {
  return row.traffic_class === "external" ? value : "—";
}

export function IpTrafficTable({
  rows,
  sort,
  order,
  onColumnSort,
}: {
  rows: IpTrafficRow[];
  sort: IpTrafficSort;
  order: IpTrafficOrder;
  onColumnSort: (key: IpTrafficSort) => void;
}) {
  const headerBtn = (key: IpTrafficSort, label: string) => (
    <button
      type="button"
      className="inline-flex items-center gap-1 font-medium text-slate-600 hover:text-slate-900 dark:text-slate-200 dark:hover:text-white"
      onClick={() => onColumnSort(key)}
    >
      {label} {sortIndicator(sort === key, order)}
    </button>
  );

  return (
    <DataTable
      data={rows.map((r) => ({ ...r, id: `${r.traffic_class}:${r.peer_key}` }))}
      columns={[
        {
          key: "traffic_class",
          title: "Type",
          render: (row) => (row.traffic_class === "client" ? "Client" : "External"),
        },
        {
          key: "peer_key",
          title: "Peer",
          titleContent: headerBtn("peer_key", "Peer"),
          render: (row) => <span className="font-mono text-xs">{row.peer_key}</span>,
        },
        {
          key: "inbound_requests",
          title: "In req",
          titleContent: headerBtn("inbound_requests", "In req"),
          render: (row) => dashExternal(row, row.inbound_requests.toLocaleString()),
        },
        {
          key: "inbound_bytes",
          title: "In bytes",
          titleContent: headerBtn("inbound_bytes", "In bytes"),
          render: (row) => dashExternal(row, formatBytes(row.inbound_bytes)),
        },
        {
          key: "egress_bytes",
          title: "Out bytes",
          titleContent: headerBtn("egress_bytes", "Out bytes"),
          render: (row) => dashExternal(row, formatBytes(row.egress_bytes)),
        },
        {
          key: "outbound_requests",
          title: "Ext req",
          titleContent: headerBtn("outbound_requests", "Ext req"),
          render: (row) =>
            row.traffic_class === "external" ? row.outbound_requests.toLocaleString() : "—",
        },
        {
          key: "outbound_bytes",
          title: "Ext bytes",
          titleContent: headerBtn("outbound_bytes", "Ext bytes"),
          render: (row) =>
            row.traffic_class === "external" ? formatBytes(row.outbound_bytes) : "—",
        },
        {
          key: "first_seen_at",
          title: "First",
          titleContent: headerBtn("first_seen_at", "First"),
          render: (row) => <span className="whitespace-nowrap">{formatWhen(row.first_seen_at)}</span>,
        },
        {
          key: "last_seen_at",
          title: "Last",
          titleContent: headerBtn("last_seen_at", "Last"),
          render: (row) => <span className="whitespace-nowrap">{formatWhen(row.last_seen_at)}</span>,
        },
        {
          key: "avg_requests_per_day",
          title: "Avg / day",
          titleContent: headerBtn("avg_per_day", "Avg / day"),
          render: (row) => dashExternal(row, formatAvg(row.avg_requests_per_day)),
        },
      ]}
    />
  );
}
