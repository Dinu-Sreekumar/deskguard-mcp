import { useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Copy,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import type { ActionExecutionResult, PendingActionItem } from "../types";
import {
  computeRemainingSeconds,
  decisionBadgeClass,
  formatTtl,
  shortHash,
} from "../utils";

interface MrtrPanelProps {
  items: PendingActionItem[];
  fetchedAtMs: number;
  loading: boolean;
  error: string | null;
  statusFilter: "PENDING" | "ALL";
  onStatusFilterChange: (status: "PENDING" | "ALL") => void;
  onRefresh: () => void;
  onDecide: (
    item: PendingActionItem,
    decision: "confirm" | "deny",
  ) => Promise<{ result?: ActionExecutionResult; error?: string }>;
}

interface CardFeedback {
  kind: "success" | "error";
  message: string;
  result?: ActionExecutionResult;
}

export function MrtrPanel({
  items,
  fetchedAtMs,
  loading,
  error,
  statusFilter,
  onStatusFilterChange,
  onRefresh,
  onDecide,
}: MrtrPanelProps) {
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [submitting, setSubmitting] = useState<Record<string, "confirm" | "deny" | null>>({});
  const [feedback, setFeedback] = useState<Record<string, CardFeedback>>({});
  const [copyState, setCopyState] = useState<{ key: string; ok: boolean } | null>(null);
  const [armedLiveNonce, setArmedLiveNonce] = useState<string | null>(null);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(timer);
  }, []);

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

  const handleDecision = async (
    item: PendingActionItem,
    decision: "confirm" | "deny",
  ) => {
    setArmedLiveNonce((current) => (current === item.nonce ? null : current));
    setSubmitting((prev) => ({ ...prev, [item.nonce]: decision }));
    setFeedback((prev) => {
      const next = { ...prev };
      delete next[item.nonce];
      return next;
    });

    const outcome = await onDecide(item, decision);
    setSubmitting((prev) => ({ ...prev, [item.nonce]: null }));

    if (outcome.error) {
      setFeedback((prev) => ({
        ...prev,
        [item.nonce]: {
          kind: "error",
          message: outcome.error as string,
        },
      }));
      return;
    }

    if (outcome.result) {
      setFeedback((prev) => ({
        ...prev,
        [item.nonce]: {
          kind: "success",
          message: `${outcome.result?.status} (${outcome.result?.mode})`,
          result: outcome.result,
        },
      }));
    }
  };

  return (
    <section className="flex flex-col overflow-hidden rounded-xl border border-borderline bg-surface">
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-borderline bg-elevated/60 px-4 py-3">
        <div className="flex items-center gap-2.5">
          <ShieldAlert className="h-4 w-4 text-amber-400" />
          <h2 className="text-sm font-semibold text-slate-100">
            MRTR Action Queue
          </h2>
          <span className="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 font-mono text-[11px] font-medium text-amber-300">
            {items.length}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <div className="inline-flex overflow-hidden rounded-md border border-borderline bg-obsidian text-[11px]">
            {(["PENDING", "ALL"] as const).map((mode) => (
              <button
                key={mode}
                type="button"
                onClick={() => onStatusFilterChange(mode)}
                className={`px-2.5 py-1 font-medium transition ${
                  statusFilter === mode
                    ? "bg-cyan-500/20 text-cyan-200"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                {mode}
              </button>
            ))}
          </div>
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

      {error && (
        <div className="border-b border-rose-500/30 bg-rose-500/10 px-4 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      <div className="max-h-[460px] space-y-3 overflow-y-auto p-4">
        {items.length === 0 ? (
          loading ? (
            <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-borderline py-10 text-center text-xs text-slate-400">
              <RefreshCw className="mb-2 h-5 w-5 animate-spin text-slate-400" />
              <p>Loading MRTR actions...</p>
            </div>
          ) : error ? null : (
            <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-borderline py-10 text-center text-xs text-slate-400">
              <ShieldCheck className="mb-2 h-6 w-6 text-emerald-500/60" />
              <p>
                {statusFilter === "PENDING"
                  ? "No pending MRTR actions in queue."
                  : "No MRTR actions in queue."}
              </p>
            </div>
          )
        ) : (
          items.map((item) => {
            const remaining = computeRemainingSeconds(
              item.expires_at,
              item.ttl_remaining_seconds,
              fetchedAtMs,
              nowMs,
            );
            const isPending = item.status.toUpperCase() === "PENDING";
            const isExpired = isPending && remaining <= 0;
            const busy = submitting[item.nonce] ?? null;
            const cardFeedback = feedback[item.nonce];
            const disabled = !isPending || isExpired || busy !== null;
            const isLiveArmed =
              !item.dry_run &&
              isPending &&
              !isExpired &&
              busy === null &&
              armedLiveNonce === item.nonce;

            return (
              <article
                key={item.nonce}
                className={`rounded-lg border p-3.5 transition ${
                  item.tainted_context
                    ? "border-amber-500/40 bg-amber-500/[0.04]"
                    : "border-borderline bg-obsidian/70"
                }`}
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded bg-cyan-500/15 px-2 py-0.5 font-mono text-xs font-semibold text-cyan-200">
                      {item.action}
                    </span>
                    <span className="font-mono text-xs font-semibold text-slate-100">
                      {item.target}
                    </span>
                    <span
                      className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${decisionBadgeClass(
                        item.status,
                      )}`}
                    >
                      {item.status}
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    {item.dry_run ? (
                      <span className="rounded border border-amber-400/50 bg-amber-500/20 px-2 py-0.5 font-mono text-[10px] font-bold uppercase tracking-wider text-amber-200">
                        DRY RUN
                      </span>
                    ) : (
                      <span className="rounded border border-rose-400/60 bg-rose-500/20 px-2 py-0.5 font-mono text-[10px] font-bold uppercase tracking-wider text-rose-200">
                        LIVE EXEC
                      </span>
                    )}
                    {item.tainted_context && (
                      <span className="inline-flex items-center gap-1 rounded border border-orange-500/50 bg-orange-500/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-orange-200">
                        <AlertTriangle className="h-3 w-3" />
                        Tainted
                      </span>
                    )}
                    {isPending && (
                      <span
                        className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium ${
                          isExpired
                            ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
                            : remaining <= 60
                              ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
                              : "border-borderline bg-elevated text-slate-300"
                        }`}
                        title={`Expires at ${item.expires_at}`}
                      >
                        <Clock className="h-3 w-3" />
                        {isExpired ? "EXPIRED" : formatTtl(remaining)}
                      </span>
                    )}
                  </div>
                </div>

                <div className="mt-2.5 grid grid-cols-1 gap-1.5 text-[11px] sm:grid-cols-2">
                  <div className="truncate text-slate-400">
                    Incident:{" "}
                    <span className="font-mono text-slate-200">
                      {item.incident_id}
                    </span>
                  </div>
                  <div className="flex items-center gap-1 truncate text-slate-400">
                    Nonce:{" "}
                    <span className="font-mono text-slate-200" title={item.nonce}>
                      {shortHash(item.nonce, 12, 6)}
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleCopy(`nonce-${item.nonce}`, item.nonce)}
                      className="text-slate-400 hover:text-cyan-300"
                      title="Copy nonce"
                      aria-label="Copy nonce"
                    >
                      <Copy className="h-3 w-3" />
                    </button>
                    {copyState?.key === `nonce-${item.nonce}` && (
                      <span
                        className={`text-[10px] ${
                          copyState.ok ? "text-emerald-400" : "text-rose-400"
                        }`}
                      >
                        {copyState.ok ? "copied" : "failed"}
                      </span>
                    )}
                  </div>
                </div>

                <pre className="mt-2 overflow-x-auto rounded border border-borderline bg-[#06090e] px-2.5 py-2 font-mono text-[11px] text-emerald-300">
                  {item.command_preview}
                </pre>

                {item.reason && (
                  <p className="mt-2 text-xs text-slate-300">{item.reason}</p>
                )}

                <div className="mt-2 flex flex-wrap items-center justify-between gap-2 border-t border-borderline/60 pt-2.5">
                  <div className="flex items-center gap-1.5 text-[11px] text-slate-400">
                    <span>args_hash:</span>
                    <code
                      className="rounded bg-elevated px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                      title={item.args_hash}
                    >
                      {shortHash(item.args_hash, 14, 6)}
                    </code>
                    <button
                      type="button"
                      onClick={() =>
                        void handleCopy(`hash-${item.nonce}`, item.args_hash)
                      }
                      className="text-slate-400 hover:text-cyan-300"
                      title="Copy full args_hash"
                      aria-label="Copy full args_hash"
                    >
                      <Copy className="h-3 w-3" />
                    </button>
                    {copyState?.key === `hash-${item.nonce}` && (
                      <span
                        className={`text-[10px] ${
                          copyState.ok ? "text-emerald-400" : "text-rose-400"
                        }`}
                      >
                        {copyState.ok ? "copied" : "failed"}
                      </span>
                    )}
                  </div>

                  <div className="flex items-center gap-2">
                    {isLiveArmed ? (
                      <>
                        <button
                          type="button"
                          onClick={() => setArmedLiveNonce(null)}
                          className="inline-flex items-center gap-1 rounded-md border border-borderline bg-elevated px-3 py-1.5 text-xs font-semibold text-slate-200 transition hover:bg-slate-700/60"
                        >
                          Cancel
                        </button>
                        <button
                          type="button"
                          disabled={disabled}
                          onClick={() => void handleDecision(item, "confirm")}
                          className="inline-flex items-center gap-1 rounded-md border border-rose-400/70 bg-rose-600/25 px-3 py-1.5 text-xs font-semibold text-rose-100 transition hover:bg-rose-600/40 disabled:cursor-not-allowed disabled:opacity-40"
                        >
                          <AlertTriangle className="h-3.5 w-3.5" />
                          {busy === "confirm" ? "Executing..." : "Confirm Live Exec"}
                        </button>
                      </>
                    ) : (
                      <>
                        <button
                          type="button"
                          disabled={disabled}
                          onClick={() => void handleDecision(item, "deny")}
                          className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-semibold text-rose-200 transition hover:bg-rose-500/20 disabled:cursor-not-allowed disabled:opacity-40"
                        >
                          <XCircle className="h-3.5 w-3.5" />
                          {busy === "deny" ? "Denying..." : "Deny"}
                        </button>
                        <button
                          type="button"
                          disabled={disabled}
                          onClick={() => {
                            if (!item.dry_run) {
                              setArmedLiveNonce(item.nonce);
                            } else {
                              void handleDecision(item, "confirm");
                            }
                          }}
                          className="inline-flex items-center gap-1 rounded-md border border-emerald-500/50 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-500/25 disabled:cursor-not-allowed disabled:opacity-40"
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          {busy === "confirm" ? "Confirming..." : "Confirm"}
                        </button>
                      </>
                    )}
                  </div>
                </div>

                {cardFeedback && (
                  <div
                    className={`mt-2.5 rounded-md border px-2.5 py-2 text-xs ${
                      cardFeedback.kind === "error"
                        ? "border-rose-500/40 bg-rose-500/10 text-rose-200"
                        : "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
                    }`}
                  >
                    <div className="font-semibold">{cardFeedback.message}</div>
                    {cardFeedback.result?.output && (
                      <pre className="mt-1 overflow-x-auto whitespace-pre-wrap font-mono text-[11px] text-slate-200">
                        {cardFeedback.result.output}
                      </pre>
                    )}
                  </div>
                )}
              </article>
            );
          })
        )}
      </div>
    </section>
  );
}
