import { useState, type FormEvent } from "react";
import {
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  Copy,
  Database,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import type { AuditResponse } from "../types";
import { decisionBadgeClass, formatTimestamp, shortHash } from "../utils";

interface AuditPanelProps {
  data: AuditResponse | null;
  loading: boolean;
  error: string | null;
  limit: number;
  offset: number;
  incidentFilter: string;
  onIncidentFilterChange: (value: string) => void;
  onPageChange: (nextOffset: number) => void;
  onRefresh: () => void;
}

export function AuditPanel({
  data,
  loading,
  error,
  limit,
  offset,
  incidentFilter,
  onIncidentFilterChange,
  onPageChange,
  onRefresh,
}: AuditPanelProps) {
  const [draftFilter, setDraftFilter] = useState(incidentFilter);
  const [copyState, setCopyState] = useState<{ key: string; ok: boolean } | null>(null);

  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const verification = data?.chain_verification;

  const startRow = total === 0 ? 0 : offset + 1;
  const endRow = Math.min(total, offset + items.length);
  const currentPage = Math.floor(offset / limit) + 1;
  const totalPages = Math.max(1, Math.ceil(total / limit));

  const handleFilterSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    onIncidentFilterChange(draftFilter.trim());
  };

  const handleClearFilter = () => {
    setDraftFilter("");
    onIncidentFilterChange("");
  };

  const handleCopy = async (key: string, value: string) => {
    let ok = false;
    if (navigator.clipboard?.writeText) {
      try {
        await navigator.clipboard.writeText(value);
        ok = true;
      } catch {
        ok = false;
      }
    }
    setCopyState({ key, ok });
    window.setTimeout(() => {
      setCopyState((current) => (current?.key === key ? null : current));
    }, 1500);
  };

  return (
    <section className="flex flex-col overflow-hidden rounded-xl border border-borderline bg-surface">
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-borderline bg-elevated/60 px-4 py-3">
        <div className="flex items-center gap-2.5">
          <Database className="h-4 w-4 text-sky-400" />
          <h2 className="text-sm font-semibold text-slate-100">
            Tamper-Evident Audit Log
          </h2>
          <span className="font-mono text-[11px] text-slate-400">
            {total} rows
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <form onSubmit={handleFilterSubmit} className="flex items-center gap-1.5">
            <div className="relative">
              <input
                type="text"
                value={draftFilter}
                onChange={(event) => setDraftFilter(event.target.value)}
                placeholder="Filter incident_id..."
                className="w-40 rounded-md border border-borderline bg-obsidian px-2.5 py-1 pr-7 font-mono text-xs text-slate-200 placeholder-slate-500 focus:border-cyan-500/60 focus:outline-none sm:w-52"
              />
              {(draftFilter || incidentFilter) && (
                <button
                  type="button"
                  onClick={handleClearFilter}
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-200"
                  aria-label="Clear incident filter"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
            <button
              type="submit"
              className="rounded-md border border-borderline bg-obsidian px-2.5 py-1 text-xs font-medium text-slate-200 transition hover:border-cyan-500/40"
            >
              Filter
            </button>
          </form>

          <button
            type="button"
            onClick={onRefresh}
            disabled={loading}
            className="inline-flex items-center gap-1 rounded-md border border-borderline bg-obsidian px-2.5 py-1 text-xs font-medium text-slate-200 transition hover:border-cyan-500/40 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </header>

      {verification && (
        <div
          className={`flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2 text-xs ${
            verification.valid
              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
              : "border-rose-500/40 bg-rose-500/15 text-rose-200"
          }`}
        >
          <div className="flex items-center gap-2 font-medium">
            {verification.valid ? (
              <ShieldCheck className="h-4 w-4 text-emerald-400" />
            ) : (
              <ShieldAlert className="h-4 w-4 text-rose-400" />
            )}
            <span>
              Hash Chain:{" "}
              <strong className="uppercase">
                {verification.valid ? "VALID" : "BROKEN"}
              </strong>
            </span>
            <span className="font-mono text-[11px] opacity-85">
              ({verification.entries_checked} entries checked)
            </span>
          </div>
          {!verification.valid && (
            <div className="flex flex-wrap items-center gap-3 font-mono text-[11px]">
              {verification.broken_at_id !== null && (
                <span className="rounded bg-rose-500/25 px-1.5 py-0.5 text-rose-100">
                  broken_at_id: {verification.broken_at_id}
                </span>
              )}
              {verification.reason && <span>{verification.reason}</span>}
            </div>
          )}
        </div>
      )}

      {error && (
        <div className="border-b border-rose-500/30 bg-rose-500/10 px-4 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      <div className="overflow-x-auto">
        <table className="w-full min-w-[960px] border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-borderline bg-obsidian/70 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
              <th className="px-3 py-2.5">ID</th>
              <th className="px-3 py-2.5">Timestamp</th>
              <th className="px-3 py-2.5">Incident</th>
              <th className="px-3 py-2.5">Evidence</th>
              <th className="px-3 py-2.5">Tool</th>
              <th className="px-3 py-2.5">Actor</th>
              <th className="px-3 py-2.5">Decision</th>
              <th className="px-3 py-2.5">Taint</th>
              <th className="px-3 py-2.5">Payload Hash</th>
              <th className="px-3 py-2.5">Prev Hash</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-borderline/60">
            {items.length === 0 ? (
              loading ? (
                <tr>
                  <td
                    colSpan={10}
                    className="px-4 py-10 text-center text-xs text-slate-500"
                  >
                    Loading audit entries...
                  </td>
                </tr>
              ) : error ? null : (
                <tr>
                  <td
                    colSpan={10}
                    className="px-4 py-10 text-center text-xs text-slate-500"
                  >
                    No audit_log entries found.
                  </td>
                </tr>
              )
            ) : (
              items.map((row) => {
                const isBrokenRow =
                  verification &&
                  !verification.valid &&
                  verification.broken_at_id === row.id;
                return (
                  <tr
                    key={row.id}
                    className={`transition hover:bg-elevated/40 ${
                      isBrokenRow ? "bg-rose-500/15" : ""
                    }`}
                  >
                    <td className="px-3 py-2 font-mono text-slate-300">
                      {row.id}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-slate-400">
                      {formatTimestamp(row.ts)}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-slate-200">
                      {row.incident_id}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-slate-400">
                      {row.evidence_id || "—"}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-cyan-300">
                      {row.tool_name}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-slate-300">
                      {row.actor}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2">
                      <span
                        className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${decisionBadgeClass(
                          row.decision,
                        )}`}
                      >
                        {row.decision}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2">
                      {row.tainted_context ? (
                        <span className="inline-flex items-center gap-1 rounded border border-orange-500/40 bg-orange-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-orange-200">
                          <AlertTriangle className="h-3 w-3" />
                          YES
                        </span>
                      ) : (
                        <span className="font-mono text-[10px] text-slate-500">
                          NO
                        </span>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-slate-300">
                      <span className="inline-flex items-center gap-1" title={row.payload_hash}>
                        {shortHash(row.payload_hash, 12, 6)}
                        <button
                          type="button"
                          onClick={() =>
                            void handleCopy(`p-${row.id}`, row.payload_hash)
                          }
                          className="text-slate-500 hover:text-cyan-300"
                          title="Copy payload_hash"
                          aria-label="Copy payload_hash"
                        >
                          <Copy className="h-3 w-3" />
                        </button>
                        {copyState?.key === `p-${row.id}` && (
                          <span
                            className={`text-[10px] ${
                              copyState.ok ? "text-emerald-400" : "text-rose-400"
                            }`}
                          >
                            {copyState.ok ? "ok" : "fail"}
                          </span>
                        )}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-slate-400">
                      <span className="inline-flex items-center gap-1" title={row.prev_hash}>
                        {shortHash(row.prev_hash, 12, 6)}
                        <button
                          type="button"
                          onClick={() => void handleCopy(`v-${row.id}`, row.prev_hash)}
                          className="text-slate-500 hover:text-cyan-300"
                          title="Copy prev_hash"
                          aria-label="Copy prev_hash"
                        >
                          <Copy className="h-3 w-3" />
                        </button>
                        {copyState?.key === `v-${row.id}` && (
                          <span
                            className={`text-[10px] ${
                              copyState.ok ? "text-emerald-400" : "text-rose-400"
                            }`}
                          >
                            {copyState.ok ? "ok" : "fail"}
                          </span>
                        )}
                      </span>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      <footer className="flex flex-wrap items-center justify-between gap-2 border-t border-borderline bg-elevated/40 px-4 py-2.5 text-xs text-slate-400">
        <span className="font-mono text-[11px]">
          Showing {startRow}–{endRow} of {total}
        </span>
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={offset <= 0 || loading}
            onClick={() => onPageChange(Math.max(0, offset - limit))}
            className="inline-flex items-center gap-1 rounded-md border border-borderline bg-obsidian px-2.5 py-1 text-xs text-slate-200 transition hover:border-cyan-500/40 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <ChevronLeft className="h-3.5 w-3.5" />
            Prev
          </button>
          <span className="font-mono text-[11px] text-slate-300">
            Page {currentPage} / {totalPages}
          </span>
          <button
            type="button"
            disabled={offset + limit >= total || loading}
            onClick={() => onPageChange(offset + limit)}
            className="inline-flex items-center gap-1 rounded-md border border-borderline bg-obsidian px-2.5 py-1 text-xs text-slate-200 transition hover:border-cyan-500/40 disabled:cursor-not-allowed disabled:opacity-40"
          >
            Next
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </footer>
    </section>
  );
}
