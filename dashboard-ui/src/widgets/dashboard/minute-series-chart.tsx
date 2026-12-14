import type { DashboardMinutePoint } from "@/shared/types/dashboard";
import { cn } from "@/shared/lib/cn";
import { EmptyState } from "@/shared/ui/status-blocks";

function formatMinuteLabel(iso: string) {
  return new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

type Props = {
  points: DashboardMinutePoint[];
  total: number;
  emptyHint: string;
  barClassName?: string;
};

export function MinuteSeriesChart({ points, total, emptyHint, barClassName }: Props) {
  if (!points.length) {
    return <EmptyState title="No data yet" description={emptyHint} />;
  }

  const max = Math.max(1, ...points.map((p) => p.count));
  const hasActivity = total > 0;

  return (
    <div className="space-y-3">
      <div
        className="flex h-36 items-end gap-px sm:gap-0.5"
        role="img"
        aria-label={`Per-minute counts for the last hour, total ${total}`}
      >
        {points.map((p) => {
          const heightPct = (p.count / max) * 100;
          return (
            <div
              key={p.minute}
              className="group relative min-w-0 flex-1"
              title={`${formatMinuteLabel(p.minute)}: ${p.count}`}
            >
              <div
                className={cn(
                  "mx-auto w-full max-w-[8px] rounded-t-sm transition-all",
                  hasActivity && p.count > 0
                    ? (barClassName ?? "bg-slate-700 dark:bg-slate-300")
                    : "bg-slate-200/80 dark:bg-slate-700/50",
                )}
                style={{
                  height: `${heightPct}%`,
                  minHeight: p.count > 0 ? "4px" : "1px",
                }}
              />
            </div>
          );
        })}
      </div>
      <div className="flex justify-between text-xs text-slate-500 dark:text-slate-400">
        <span>60 min ago</span>
        <span>Now</span>
      </div>
      <p className="text-xs text-slate-500 dark:text-slate-400">
        {hasActivity ? `${total.toLocaleString()} in the last hour` : emptyHint}
      </p>
    </div>
  );
}
