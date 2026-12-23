import { useCallback, useEffect, useRef, useState } from "react";
import {
  KeyRound,
  LayoutGrid,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  ApiError,
  clearSessionToken,
  decidePendingAction,
  fetchAudit,
  fetchEvalSummary,
  fetchPendingActions,
  loadSessionToken,
  saveSessionToken,
  startEventStream,
} from "./api";
import { AuditPanel } from "./components/AuditPanel";
import { BenchmarkPanel } from "./components/BenchmarkPanel";
import { MrtrPanel } from "./components/MrtrPanel";
import { TokenGate } from "./components/TokenGate";
import { TracePanel } from "./components/TracePanel";
import type {
  ActionExecutionResult,
  AuditResponse,
  EvalSummaryResponse,
  PendingActionItem,
  StreamStatus,
  ToolCallEvent,
} from "./types";

type ActiveTab = "overview" | "trace" | "mrtr" | "audit" | "benchmarks";

const AUDIT_LIMIT = 50;
const MAX_TRACE_EVENTS = 200;

export function App() {
  const [token, setToken] = useState<string>(() => loadSessionToken());
  const [tokenModalOpen, setTokenModalOpen] = useState<boolean>(
    () => !loadSessionToken(),
  );
  const [authError, setAuthError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<ActiveTab>("overview");

  const [streamStatus, setStreamStatus] = useState<StreamStatus>("disconnected");
  const [streamDetail, setStreamDetail] = useState<string>("");
  const [traceEvents, setTraceEvents] = useState<ToolCallEvent[]>([]);
  const [paused, setPaused] = useState<boolean>(false);
  const [bufferedCount, setBufferedCount] = useState<number>(0);
  const pausedRef = useRef<boolean>(false);
  const bufferRef = useRef<ToolCallEvent[]>([]);

  const [pendingItems, setPendingItems] = useState<PendingActionItem[]>([]);
  const [pendingFetchedAtMs, setPendingFetchedAtMs] = useState<number>(() =>
    Date.now(),
  );
  const [pendingStatusFilter, setPendingStatusFilter] = useState<
    "PENDING" | "ALL"
  >("PENDING");
  const [pendingLoading, setPendingLoading] = useState<boolean>(false);
  const [pendingError, setPendingError] = useState<string | null>(null);

  const [auditData, setAuditData] = useState<AuditResponse | null>(null);
  const [auditOffset, setAuditOffset] = useState<number>(0);
  const [auditIncidentFilter, setAuditIncidentFilter] = useState<string>("");
  const [auditLoading, setAuditLoading] = useState<boolean>(false);
  const [auditError, setAuditError] = useState<string | null>(null);

  const [evalData, setEvalData] = useState<EvalSummaryResponse | null>(null);
  const [evalLoading, setEvalLoading] = useState<boolean>(false);
  const [evalError, setEvalError] = useState<string | null>(null);

  useEffect(() => {
    pausedRef.current = paused;
  }, [paused]);

  const handleUnauthorized = useCallback((detail?: string) => {
    setAuthError(
      detail ||
        "Bearer token missing or rejected (401). Enter a valid server token to reconnect.",
    );
    setTokenModalOpen(true);
    setStreamStatus("unauthorized");
  }, []);

  const refreshPending = useCallback(
    async (overrideStatus?: "PENDING" | "ALL") => {
      if (!token) {
        return;
      }
      const mode = overrideStatus ?? pendingStatusFilter;
      setPendingLoading(true);
      setPendingError(null);
      try {
        const res = await fetchPendingActions(token, mode);
        setPendingItems(res.items);
        setPendingFetchedAtMs(Date.now());
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          handleUnauthorized(`${err.code}: ${err.message}`);
        } else {
          setPendingError(
            err instanceof Error ? err.message : "Failed to load pending actions",
          );
        }
      } finally {
        setPendingLoading(false);
      }
    },
    [token, pendingStatusFilter, handleUnauthorized],
  );

  const refreshAudit = useCallback(
    async (overrideOffset?: number, overrideFilter?: string) => {
      if (!token) {
        return;
      }
      const nextOffset = overrideOffset ?? auditOffset;
      const nextFilter = overrideFilter ?? auditIncidentFilter;
      setAuditLoading(true);
      setAuditError(null);
      try {
        const res = await fetchAudit(token, {
          limit: AUDIT_LIMIT,
          offset: nextOffset,
          incidentId: nextFilter,
        });
        setAuditData(res);
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          handleUnauthorized(`${err.code}: ${err.message}`);
        } else {
          setAuditError(
            err instanceof Error ? err.message : "Failed to load audit log",
          );
        }
      } finally {
        setAuditLoading(false);
      }
    },
    [token, auditOffset, auditIncidentFilter, handleUnauthorized],
  );

  const refreshEval = useCallback(async () => {
    if (!token) {
      return;
    }
    setEvalLoading(true);
    setEvalError(null);
    try {
      const res = await fetchEvalSummary(token);
      setEvalData(res);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handleUnauthorized(`${err.code}: ${err.message}`);
      } else {
        setEvalError(
          err instanceof Error ? err.message : "Failed to load eval summary",
        );
      }
    } finally {
      setEvalLoading(false);
    }
  }, [token, handleUnauthorized]);

  const refreshAll = useCallback(() => {
    void refreshPending();
    void refreshAudit();
    void refreshEval();
  }, [refreshPending, refreshAudit, refreshEval]);

  useEffect(() => {
    if (!token || tokenModalOpen) {
      if (!token) {
        setStreamStatus("disconnected");
      }
      return;
    }

    const stopStream = startEventStream({
      token,
      onEvent: (event) => {
        if (pausedRef.current) {
          bufferRef.current = [event, ...bufferRef.current].slice(
            0,
            MAX_TRACE_EVENTS,
          );
          setBufferedCount(bufferRef.current.length);
          return;
        }
        setTraceEvents((prev) => [event, ...prev].slice(0, MAX_TRACE_EVENTS));
      },
      onStatus: (status, detail) => {
        setStreamStatus(status);
        setStreamDetail(detail ?? "");
      },
      onUnauthorized: () => {
        handleUnauthorized("GET /api/stream returned 401 Unauthorized.");
      },
    });

    return () => {
      stopStream();
    };
  }, [token, tokenModalOpen, handleUnauthorized]);

  const refreshPendingRef = useRef(refreshPending);
  const refreshAuditRef = useRef(refreshAudit);
  const refreshEvalRef = useRef(refreshEval);

  useEffect(() => {
    refreshPendingRef.current = refreshPending;
  }, [refreshPending]);

  useEffect(() => {
    refreshAuditRef.current = refreshAudit;
  }, [refreshAudit]);

  useEffect(() => {
    refreshEvalRef.current = refreshEval;
  }, [refreshEval]);

  useEffect(() => {
    if (!token || tokenModalOpen) {
      return;
    }
    void refreshPendingRef.current();
    void refreshAuditRef.current();
    void refreshEvalRef.current();

    const pollTimer = window.setInterval(() => {
      void refreshPendingRef.current();
    }, 10000);

    return () => {
      window.clearInterval(pollTimer);
    };
  }, [token, tokenModalOpen]);

  const handleSaveToken = (nextToken: string) => {
    saveSessionToken(nextToken);
    setAuthError(null);
    setToken(nextToken);
    setTokenModalOpen(false);
  };

  const handleClearToken = () => {
    clearSessionToken();
    setToken("");
    setAuthError(null);
    setTraceEvents([]);
    setPaused(false);
    pausedRef.current = false;
    bufferRef.current = [];
    setBufferedCount(0);
    setPendingItems([]);
    setPendingStatusFilter("PENDING");
    setPendingError(null);
    setAuditData(null);
    setAuditOffset(0);
    setAuditIncidentFilter("");
    setAuditError(null);
    setEvalData(null);
    setEvalError(null);
    setStreamDetail("");
    setStreamStatus("disconnected");
    setTokenModalOpen(true);
  };

  const handleTogglePause = () => {
    if (paused) {
      const queued = bufferRef.current;
      bufferRef.current = [];
      setBufferedCount(0);
      setPaused(false);
      if (queued.length > 0) {
        setTraceEvents((prev) =>
          [...queued, ...prev].slice(0, MAX_TRACE_EVENTS),
        );
      }
      return;
    }
    setPaused(true);
  };

  const handleClearTrace = () => {
    setTraceEvents([]);
    bufferRef.current = [];
    setBufferedCount(0);
  };

  const handleDecideAction = async (
    item: PendingActionItem,
    decision: "confirm" | "deny",
  ): Promise<{ result?: ActionExecutionResult; error?: string }> => {
    try {
      const result = await decidePendingAction(token, item.nonce, decision, {
        incident_id: item.incident_id,
        args_hash: item.args_hash,
      });
      void refreshPending();
      void refreshAudit();
      return { result };
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 401) {
          handleUnauthorized(`${err.code}: ${err.message}`);
        } else {
          void refreshPending();
        }
        return { error: `${err.code}: ${err.message}` };
      }
      return {
        error: err instanceof Error ? err.message : "Action request failed",
      };
    }
  };

  const chainValid = auditData?.chain_verification?.valid;
  const pendingCount = pendingItems.filter(
    (item) => item.status.toUpperCase() === "PENDING",
  ).length;

  const tabs: { id: ActiveTab; label: string }[] = [
    { id: "overview", label: "Overview" },
    { id: "trace", label: "Live Trace" },
    { id: "mrtr", label: `MRTR (${pendingCount})` },
    { id: "audit", label: "Audit Log" },
    { id: "benchmarks", label: "Benchmarks" },
  ];

  return (
    <div className="min-h-screen bg-obsidian text-slate-100">
      <header className="sticky top-0 z-30 border-b border-borderline bg-surface/95 backdrop-blur">
        <div className="mx-auto flex max-w-[1600px] flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-500/40 bg-cyan-500/10 text-cyan-300">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-sm font-bold tracking-tight text-slate-100 sm:text-base">
                DeskGuard SOC Console
              </h1>
              <p className="text-[11px] text-slate-400">
                Local-first incident trace, MRTR review & audit integrity
              </p>
            </div>
          </div>

          <nav className="flex flex-wrap items-center gap-1 rounded-lg border border-borderline bg-obsidian p-1">
            {tabs.map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium transition ${
                  activeTab === tab.id
                    ? "bg-cyan-500/20 text-cyan-200"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                {tab.id === "overview" && <LayoutGrid className="h-3.5 w-3.5" />}
                {tab.label}
              </button>
            ))}
          </nav>

          <div className="flex flex-wrap items-center gap-2">
            {chainValid !== undefined && (
              <span
                className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-1 text-[11px] font-medium ${
                  chainValid
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                    : "border-rose-500/40 bg-rose-500/15 text-rose-300"
                }`}
              >
                {chainValid ? (
                  <ShieldCheck className="h-3.5 w-3.5" />
                ) : (
                  <ShieldAlert className="h-3.5 w-3.5" />
                )}
                Chain {chainValid ? "Valid" : "Broken"}
              </span>
            )}

            <button
              type="button"
              onClick={refreshAll}
              disabled={!token}
              className="inline-flex items-center gap-1 rounded-md border border-borderline bg-obsidian px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/40 disabled:opacity-40"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </button>

            <button
              type="button"
              onClick={() => setTokenModalOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-md border border-borderline bg-obsidian px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/40"
            >
              <KeyRound className="h-3.5 w-3.5 text-cyan-400" />
              {token ? "Token Set" : "Sign In"}
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-[1600px] space-y-5 px-4 py-5 sm:px-6">
        {activeTab === "overview" && (
          <>
            <div className="grid grid-cols-1 gap-5 xl:grid-cols-2">
              <TracePanel
                events={traceEvents}
                status={streamStatus}
                statusDetail={streamDetail}
                paused={paused}
                bufferedCount={bufferedCount}
                onTogglePause={handleTogglePause}
                onClear={handleClearTrace}
              />
              <MrtrPanel
                items={pendingItems}
                fetchedAtMs={pendingFetchedAtMs}
                loading={pendingLoading}
                error={pendingError}
                statusFilter={pendingStatusFilter}
                onStatusFilterChange={(next) => {
                  setPendingStatusFilter(next);
                  void refreshPending(next);
                }}
                onRefresh={() => void refreshPending()}
                onDecide={handleDecideAction}
              />
            </div>
            <AuditPanel
              data={auditData}
              loading={auditLoading}
              error={auditError}
              limit={AUDIT_LIMIT}
              offset={auditOffset}
              incidentFilter={auditIncidentFilter}
              onIncidentFilterChange={(next) => {
                setAuditIncidentFilter(next);
                setAuditOffset(0);
                void refreshAudit(0, next);
              }}
              onPageChange={(nextOffset) => {
                setAuditOffset(nextOffset);
                void refreshAudit(nextOffset);
              }}
              onRefresh={() => void refreshAudit()}
            />
            <BenchmarkPanel
              data={evalData}
              loading={evalLoading}
              error={evalError}
              onRefresh={() => void refreshEval()}
            />
          </>
        )}

        {activeTab === "trace" && (
          <TracePanel
            events={traceEvents}
            status={streamStatus}
            statusDetail={streamDetail}
            paused={paused}
            bufferedCount={bufferedCount}
            expanded
            onTogglePause={handleTogglePause}
            onClear={handleClearTrace}
          />
        )}

        {activeTab === "mrtr" && (
          <MrtrPanel
            items={pendingItems}
            fetchedAtMs={pendingFetchedAtMs}
            loading={pendingLoading}
            error={pendingError}
            statusFilter={pendingStatusFilter}
            onStatusFilterChange={(next) => {
              setPendingStatusFilter(next);
              void refreshPending(next);
            }}
            onRefresh={() => void refreshPending()}
            onDecide={handleDecideAction}
          />
        )}

        {activeTab === "audit" && (
          <AuditPanel
            data={auditData}
            loading={auditLoading}
            error={auditError}
            limit={AUDIT_LIMIT}
            offset={auditOffset}
            incidentFilter={auditIncidentFilter}
            onIncidentFilterChange={(next) => {
              setAuditIncidentFilter(next);
              setAuditOffset(0);
              void refreshAudit(0, next);
            }}
            onPageChange={(nextOffset) => {
              setAuditOffset(nextOffset);
              void refreshAudit(nextOffset);
            }}
            onRefresh={() => void refreshAudit()}
          />
        )}

        {activeTab === "benchmarks" && (
          <BenchmarkPanel
            data={evalData}
            loading={evalLoading}
            error={evalError}
            onRefresh={() => void refreshEval()}
          />
        )}
      </main>

      {tokenModalOpen && (
        <TokenGate
          initialToken={token}
          authError={authError}
          dismissible={Boolean(token)}
          onSave={handleSaveToken}
          onClear={handleClearToken}
          onDismiss={() => setTokenModalOpen(false)}
        />
      )}
    </div>
  );
}

export default App;
