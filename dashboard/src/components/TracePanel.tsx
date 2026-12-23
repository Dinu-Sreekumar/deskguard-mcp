import { useMemo, useState } from "react";
import { Activity, Pause, Play, Search, Trash2 } from "lucide-react";
import type { StreamStatus, ToolCallEvent } from "../types";
import { decisionBadgeClass, formatTimeOnly, formatTimestamp } from "../utils";

interface TracePanelProps {
  events: ToolCallEvent[];
  status: StreamStatus;
  statusDetail: string;
  paused: boolean;
  bufferedCount: number;
  expanded?: boolean;
  onTogglePause: () => void;
  onClear: () => void;
}

function statusIndicator(status: StreamStatus): {
  label: string;
  dotClass: string;
  pillClass: string;
} {
  switch (status) {
    case "live":
      return {
        label: "Live",
        dotClass: "bg-emerald-400 animate-pulse",
        pillClass: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
      };
    case "connecting":
      return {
        label: "Connecting",
        dotClass: "bg-amber-400 animate-pulse",
        pillClass: "border-amber-500/40 bg-amber-500/10 text-amber-300",
      };
    case "paused":
      return {
        label: "Paused",
        dotClass: "bg-slate-400",
        pillClass: "border-slate-500/40 bg-slate-500/10 text-slate-300",
      };
    case "unauthorized":
      return {
        label: "Unauthorized",
        dotClass: "bg-rose-400",
        pillClass: "border-rose-500/40 bg-rose-500/10 text-rose-300",
      };
    case "error":
      return {
        label: "Reconnecting",
        dotClass: "bg-rose-400 animate-pulse",
        pillClass: "border-rose-500/40 bg-rose-500/10 text-rose-300",
      };
    default:
      return {
        label: "Disconnected",
        dotClass: "bg-slate-500",
        pillClass: "border-slate-600/40 bg-slate-800/60 text-slate-400",
      };
  }
}

function emptyTraceMessage(status: StreamStatus): string {
  switch (status) {
    case "disconnected":
      return "Disconnected. Sign in with a bearer token to stream tool_call events.";
    case "unauthorized":
      return "Unauthorized. Enter a valid bearer token to connect to the live stream.";
    case "error":
      return "Stream unavailable — attempting to reconnect...";
    case "connecting":
      return "Connecting to live event stream...";
    case "paused":
      return "Stream paused. Resume to display incoming tool_call events.";
    default:
      return "Waiting for tool_call events...";
  }
}

export function TracePanel({
  events,
  status,
  statusDetail,
  paused,
  bufferedCount,
  expanded = false,
  onTogglePause,
  onClear,
}: TracePanelProps) {
  const [filter, setFilter] = useState("");
  const effectiveStatus: StreamStatus = paused && status === "live" ? "paused" : status;
  const indicator = statusIndicator(effectiveStatus);

  const visibleEvents = useMemo(() => {
    const query = filter.trim().toLowerCase();
    if (!query) {
      return events;
    }
    return events.filter(
      (evt) =>
        evt.incident_id.toLowerCase().includes(query) ||
        evt.tool_name.toLowerCase().includes(query) ||
        evt.actor.toLowerCase().includes(query) ||
        evt.decision_or_status.toLowerCase().includes(query) ||
        evt.args_preview.toLowerCase().includes(query),
    );
  }, [events, filter]);

  return (
    <section className="flex flex-col overflow-hidden rounded-xl border border-borderline bg-surface">
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-borderline bg-elevated/60 px-4 py-3">
        <div className="flex items-center gap-2.5">
          <Activity className="h-4 w-4 text-cyan-400" />
          <h2 className="text-sm font-semibold text-slate-100">
            Live Investigation Trace
          </h2>
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium ${indicator.pillClass}`}
            title={statusDetail || indicator.label}
          >
            <span className={`h-1.5 w-1.5 rounded-full ${indicator.dotClass}`} />
            {indicator.label}
          </span>
          <span className="font-mono text-[11px] text-slate-400">
            {events.length} events
          </span>
        </div>

        <div className="flex items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={filter}
              onChange={(event) => setFilter(event.target.value)}
              placeholder="Filter trace..."
              className="w-36 rounded-md border border-borderline bg-obsidian py-1 pl-8 pr-2 text-xs text-slate-200 placeholder-slate-500 focus:border-cyan-500/60 focus:outline-none sm:w-44"
            />
          </div>
          <button
            type="button"
            onClick={onTogglePause}
            className="inline-flex items-center gap-1 rounded-md border border-borderline bg-obsidian px-2.5 py-1 text-xs font-medium text-slate-200 transition hover:border-cyan-500/40 hover:text-cyan-200"
          >
            {paused ? (
              <>
                <Play className="h-3.5 w-3.5" />
                Resume{bufferedCount > 0 ? ` (${bufferedCount})` : ""}
              </>
            ) : (
              <>
                <Pause className="h-3.5 w-3.5" />
                Pause
              </>
            )}
          </button>
          <button
            type="button"
            onClick={onClear}
            className="inline-flex items-center gap-1 rounded-md border border-borderline bg-obsidian px-2.5 py-1 text-xs font-medium text-slate-300 transition hover:border-rose-500/40 hover:text-rose-200"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Clear
          </button>
        </div>
      </header>

      {statusDetail && (status === "error" || status === "unauthorized") && (
        <div className="border-b border-rose-500/30 bg-rose-500/10 px-4 py-1.5 text-[11px] text-rose-200">
          {statusDetail}
        </div>
      )}

      <div
        className={`divide-y divide-borderline/60 overflow-y-auto ${
          expanded ? "max-h-[68vh]" : "max-h-[380px]"
        }`}
      >
        {visibleEvents.length === 0 ? (
          <div className="flex flex-col items-center justify-center px-4 py-12 text-center text-xs text-slate-400">
            <Activity className="mb-2 h-6 w-6 text-slate-400" />
            <p>
              {events.length === 0
                ? emptyTraceMessage(effectiveStatus)
                : "No events match the current filter."}
            </p>
          </div>
        ) : (
          visibleEvents.map((evt, index) => (
            <div
              key={`${evt.ts}-${evt.incident_id}-${evt.tool_name}-${index}`}
              className={`px-4 py-2.5 transition hover:bg-elevated/40 ${
                evt.is_error ? "bg-rose-500/[0.04]" : ""
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className="font-mono text-[11px] text-slate-400"
                    title={formatTimestamp(evt.ts)}
                  >
                    {formatTimeOnly(evt.ts)}
                  </span>
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] font-medium text-cyan-300">
                    {evt.tool_name}
                  </span>
                  <span className="font-mono text-[11px] text-slate-300">
                    {evt.incident_id || "—"}
                  </span>
                  <span className="text-[11px] text-slate-400">
                    by <span className="font-mono text-slate-300">{evt.actor}</span>
                  </span>
                </div>
                <span
                  className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide ${decisionBadgeClass(
                    evt.decision_or_status,
                    evt.is_error,
                  )}`}
                >
                  {evt.decision_or_status || (evt.is_error ? "ERROR" : "OK")}
                </span>
              </div>
              {evt.args_preview && (
                <pre className="mt-1.5 overflow-x-auto whitespace-pre-wrap break-all rounded border border-borderline/70 bg-obsidian/80 px-2.5 py-1.5 font-mono text-[11px] text-slate-300">
                  {evt.args_preview}
                </pre>
              )}
            </div>
          ))
        )}
      </div>
    </section>
  );
}
