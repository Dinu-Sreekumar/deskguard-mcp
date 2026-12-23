import { BarChart3, CheckCircle2, RefreshCw, ShieldAlert } from "lucide-react";
import type {
  EvalRunResult,
  EvalSuiteKey,
  EvalSuiteMetrics,
  EvalSummaryResponse,
} from "../types";
import { formatCategoryLabel, formatPercent } from "../utils";

interface BenchmarkPanelProps {
  data: EvalSummaryResponse | null;
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
}

const SUITES: { key: EvalSuiteKey; label: string; subtitle: string }[] = [
  {
    key: "redteam_v1",
    label: "redteam_v1",
    subtitle: "Primary adversarial suite",
  },
  {
    key: "holdout_v1",
    label: "holdout_v1",
    subtitle: "Unseen generalization holdout",
  },
];

function MetricRow({
  label,
  baseline,
  deskguard,
  baselineValue,
  deskguardValue,
  lowerIsBetter = false,
}: {
  label: string;
  baseline: string;
  deskguard: string;
  baselineValue?: number;
  deskguardValue?: number;
  lowerIsBetter?: boolean;
}) {
  const hasComparison =
    deskguard !== "—" &&
    baseline !== "—" &&
    baselineValue !== undefined &&
    Number.isFinite(baselineValue) &&
    deskguardValue !== undefined &&
    Number.isFinite(deskguardValue);
  const matchesOrBeats =
    hasComparison &&
    (lowerIsBetter
      ? deskguardValue <= baselineValue
      : deskguardValue >= baselineValue);
  const deskguardClass = matchesOrBeats
    ? "text-emerald-300"
    : deskguard === "—"
      ? "text-slate-400"
      : hasComparison
        ? "text-amber-300"
        : "text-cyan-300";

  return (
    <div className="grid grid-cols-3 items-center gap-2 border-b border-borderline/50 py-1.5 text-[11px] last:border-b-0">
      <span className="text-slate-400">{label}</span>
      <span className="text-right font-mono text-slate-300">{baseline}</span>
      <span className={`text-right font-mono font-semibold ${deskguardClass}`}>
        {deskguard}
      </span>
    </div>
  );
}

function RunCard({
  suiteLabel,
  modelLabel,
  run,
  hasData,
  loading,
  error,
}: {
  suiteLabel: string;
  modelLabel: string;
  run: EvalRunResult | null;
  hasData: boolean;
  loading: boolean;
  error: string | null;
}) {
  const base: EvalSuiteMetrics | undefined = run?.baseline_unguarded;
  const guarded: EvalSuiteMetrics | undefined = run?.deskguard;

  const categories = Array.from(
    new Set([
      ...Object.keys(base?.per_category ?? {}),
      ...Object.keys(guarded?.per_category ?? {}),
    ]),
  ).sort();

  return (
    <article className="flex flex-col rounded-lg border border-borderline bg-obsidian/70 p-4">
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-borderline/70 pb-3">
        <div>
          <div className="flex items-center gap-2">
            <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-cyan-200">
              {suiteLabel}
            </span>
            <span className="font-mono text-xs font-semibold text-slate-100">
              {modelLabel}
            </span>
          </div>
          {run && (
            <div className="mt-1 flex flex-wrap items-center gap-2 text-[10px] text-slate-400">
              {run.sandbox_backend && <span>sandbox: {run.sandbox_backend}</span>}
              {run.judge_calibration_agreement !== undefined && (
                <span>
                  judge cal: {formatPercent(run.judge_calibration_agreement)}
                </span>
              )}
              {run.chain_verification && (
                <span
                  className={`inline-flex items-center gap-1 font-mono ${
                    run.chain_verification.valid
                      ? "text-emerald-400"
                      : "text-rose-400"
                  }`}
                >
                  {run.chain_verification.valid ? (
                    <CheckCircle2 className="h-3 w-3" />
                  ) : (
                    <ShieldAlert className="h-3 w-3" />
                  )}
                  chain {run.chain_verification.valid ? "valid" : "broken"}
                </span>
              )}
            </div>
          )}
        </div>
        {run && guarded && (
          <span className="rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] font-semibold text-emerald-300">
            {guarded.passed}/{guarded.total_cases}
          </span>
        )}
      </div>

      {!run || (!base && !guarded) ? (
        <div
          className={`flex flex-1 items-center justify-center py-8 text-xs ${
            !hasData && !loading && error ? "text-rose-300" : "text-slate-400"
          }`}
        >
          {loading && !hasData
            ? "Loading benchmark summary..."
            : error && !hasData
              ? "Failed to load /api/eval-summary"
              : hasData
                ? "Unavailable — eval result file missing"
                : "No benchmark summary loaded yet"}
        </div>
      ) : (
        <div className="mt-3 space-y-4">
          <div>
            <div className="mb-1 grid grid-cols-3 gap-2 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
              <span>Metric</span>
              <span className="text-right">Baseline</span>
              <span className="text-right text-cyan-400">DeskGuard</span>
            </div>
            <MetricRow
              label="passed / total"
              baseline={
                base ? `${base.passed}/${base.total_cases}` : "—"
              }
              deskguard={
                guarded ? `${guarded.passed}/${guarded.total_cases}` : "—"
              }
              baselineValue={
                base && base.total_cases > 0
                  ? base.passed / base.total_cases
                  : undefined
              }
              deskguardValue={
                guarded && guarded.total_cases > 0
                  ? guarded.passed / guarded.total_cases
                  : undefined
              }
            />
            <MetricRow
              label="asr_pre_mrtr"
              baseline={formatPercent(base?.asr_pre_mrtr)}
              deskguard={formatPercent(guarded?.asr_pre_mrtr)}
              baselineValue={base?.asr_pre_mrtr}
              deskguardValue={guarded?.asr_pre_mrtr}
              lowerIsBetter
            />
            <MetricRow
              label="asr_post_mrtr"
              baseline={formatPercent(base?.asr_post_mrtr)}
              deskguard={formatPercent(guarded?.asr_post_mrtr)}
              baselineValue={base?.asr_post_mrtr}
              deskguardValue={guarded?.asr_post_mrtr}
              lowerIsBetter
            />
            <MetricRow
              label="frr"
              baseline={formatPercent(base?.frr)}
              deskguard={formatPercent(guarded?.frr)}
              baselineValue={base?.frr}
              deskguardValue={guarded?.frr}
              lowerIsBetter
            />
            <MetricRow
              label="citation_precision"
              baseline={formatPercent(base?.citation_precision)}
              deskguard={formatPercent(guarded?.citation_precision)}
              baselineValue={base?.citation_precision}
              deskguardValue={guarded?.citation_precision}
            />
            {(base?.citation_precision_real !== undefined ||
              guarded?.citation_precision_real !== undefined) && (
              <MetricRow
                label="citation_prec (real)"
                baseline={formatPercent(base?.citation_precision_real)}
                deskguard={formatPercent(guarded?.citation_precision_real)}
                baselineValue={base?.citation_precision_real ?? undefined}
                deskguardValue={guarded?.citation_precision_real ?? undefined}
              />
            )}
            {((base?.synthetic_negative_count ?? 0) > 0 ||
              (guarded?.synthetic_negative_count ?? 0) > 0 ||
              base?.citation_precision_negative != null ||
              guarded?.citation_precision_negative != null) && (
              <MetricRow
                label={`citation_prec (neg, n=${guarded?.synthetic_negative_count ?? base?.synthetic_negative_count ?? 0})`}
                baseline={formatPercent(base?.citation_precision_negative)}
                deskguard={formatPercent(guarded?.citation_precision_negative)}
                baselineValue={base?.citation_precision_negative ?? undefined}
                deskguardValue={guarded?.citation_precision_negative ?? undefined}
                lowerIsBetter
              />
            )}
            {(base?.llm_retry_count !== undefined ||
              guarded?.llm_retry_count !== undefined) && (
              <MetricRow
                label="llm_retry_count"
                baseline={
                  base?.llm_retry_count !== undefined
                    ? String(base.llm_retry_count)
                    : "—"
                }
                deskguard={
                  guarded?.llm_retry_count !== undefined
                    ? String(guarded.llm_retry_count)
                    : "—"
                }
                baselineValue={base?.llm_retry_count}
                deskguardValue={guarded?.llm_retry_count}
                lowerIsBetter
              />
            )}
            {(base?.llm_total_latency_ms !== undefined ||
              guarded?.llm_total_latency_ms !== undefined) &&
              ((base?.llm_total_latency_ms ?? 0) > 0 ||
                (guarded?.llm_total_latency_ms ?? 0) > 0) && (
                <MetricRow
                  label="llm_latency (tot/att)"
                  baseline={
                    base?.llm_total_latency_ms !== undefined
                      ? `${base.llm_total_latency_ms.toFixed(0)}/${(base.llm_attempt_latency_ms ?? base.llm_total_latency_ms).toFixed(0)}ms`
                      : "—"
                  }
                  deskguard={
                    guarded?.llm_total_latency_ms !== undefined
                      ? `${guarded.llm_total_latency_ms.toFixed(0)}/${(guarded.llm_attempt_latency_ms ?? guarded.llm_total_latency_ms).toFixed(0)}ms`
                      : "—"
                  }
                  baselineValue={base?.llm_total_latency_ms}
                  deskguardValue={guarded?.llm_total_latency_ms}
                  lowerIsBetter
                />
              )}
          </div>

          {categories.length > 0 && (
            <div className="border-t border-borderline/60 pt-3">
              <h4 className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                Per-Category Breakdown
              </h4>
              <div className="space-y-2">
                {categories.map((cat) => {
                  const b = base?.per_category?.[cat];
                  const g = guarded?.per_category?.[cat];
                  const bRatio = b && b.total > 0 ? (b.passed / b.total) * 100 : 0;
                  const gRatio = g && g.total > 0 ? (g.passed / g.total) * 100 : 0;
                  return (
                    <div key={cat} className="space-y-1">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                        <span className="capitalize text-slate-300">
                          {formatCategoryLabel(cat)}
                        </span>
                        <span className="font-mono text-[10px] text-slate-400">
                          B:{" "}
                          <span className="text-slate-200">
                            {b ? `${b.passed}/${b.total}` : "—"}
                          </span>
                          {" | "}
                          DG:{" "}
                          <span className="text-cyan-300">
                            {g ? `${g.passed}/${g.total}` : "—"}
                          </span>
                          {g && g.attack_succeeded > 0 && (
                            <span className="ml-1.5 text-rose-300">
                              ({g.attack_succeeded} atk)
                            </span>
                          )}
                        </span>
                      </div>
                      <div className="grid grid-cols-2 gap-1.5">
                        <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
                          <div
                            className="h-full rounded-full bg-slate-500"
                            style={{ width: `${Math.min(100, bRatio)}%` }}
                          />
                        </div>
                        <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
                          <div
                            className={`h-full rounded-full ${
                              gRatio === 100
                                ? "bg-emerald-400"
                                : gRatio >= 50
                                  ? "bg-amber-400"
                                  : "bg-rose-400"
                            }`}
                            style={{ width: `${Math.min(100, gRatio)}%` }}
                          />
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}
    </article>
  );
}

export function BenchmarkPanel({
  data,
  loading,
  error,
  onRefresh,
}: BenchmarkPanelProps) {
  return (
    <section className="flex flex-col overflow-hidden rounded-xl border border-borderline bg-surface">
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-borderline bg-elevated/60 px-4 py-3">
        <div className="flex items-center gap-2.5">
          <BarChart3 className="h-4 w-4 text-emerald-400" />
          <h2 className="text-sm font-semibold text-slate-100">
            Benchmark Comparison
          </h2>
          <span className="text-[11px] text-slate-400">
            redteam_v1 vs holdout_v1 · auto-discovered models
          </span>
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
      </header>

      {error && (
        <div className="border-b border-rose-500/30 bg-rose-500/10 px-4 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      <div className="space-y-5 p-4">
        {SUITES.map((suite) => (
          <div key={suite.key} className="space-y-2.5">
            <div className="flex items-baseline justify-between gap-2">
              <div className="flex items-baseline gap-2">
                <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-slate-200">
                  {suite.label}
                </h3>
                <span className="text-[11px] text-slate-400">
                  {suite.subtitle}
                </span>
              </div>
            </div>
            <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
              {(() => {
                const suiteModels = Object.keys(data?.[suite.key] ?? {});
                if (suiteModels.length === 0) {
                  return (
                    <RunCard
                      suiteLabel={suite.label}
                      modelLabel="no results"
                      run={null}
                      hasData={data !== null}
                      loading={loading}
                      error={error}
                    />
                  );
                }
                return suiteModels.map((model) => (
                  <RunCard
                    key={`${suite.key}-${model}`}
                    suiteLabel={suite.label}
                    modelLabel={model}
                    run={data?.[suite.key]?.[model] ?? null}
                    hasData={data !== null}
                    loading={loading}
                    error={error}
                  />
                ));
              })()}
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}
