export function shortHash(value: string, head = 14, tail = 6): string {
  if (!value) {
    return "-";
  }
  if (value.length <= head + tail + 3) {
    return value;
  }
  return `${value.slice(0, head)}...${value.slice(-tail)}`;
}

export function formatTimestamp(ts: string): string {
  if (!ts) {
    return "-";
  }
  const parsed = Date.parse(ts);
  if (Number.isNaN(parsed)) {
    return ts;
  }
  return new Date(parsed).toISOString().replace("T", " ").replace(".000Z", "Z");
}

export function formatTimeOnly(ts: string): string {
  if (!ts) {
    return "-";
  }
  const parsed = Date.parse(ts);
  if (Number.isNaN(parsed)) {
    return ts;
  }
  return new Date(parsed).toISOString().slice(11, 19);
}

export function formatPercent(value: number | undefined | null): string {
  if (value === undefined || value === null || Number.isNaN(value)) {
    return "—";
  }
  return `${(value * 100).toFixed(1)}%`;
}

export function formatTtl(seconds: number): string {
  const clamped = Math.max(0, Math.floor(seconds));
  const mins = Math.floor(clamped / 60);
  const secs = clamped % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

export function computeRemainingSeconds(
  expiresAt: string,
  initialRemaining: number,
  fetchedAtMs: number,
  nowMs: number,
): number {
  const elapsedSeconds = Math.max(0, (nowMs - fetchedAtMs) / 1000);
  if (Number.isFinite(initialRemaining)) {
    return Math.max(0, Math.floor(initialRemaining - elapsedSeconds));
  }
  const expiresMs = Date.parse(expiresAt);
  if (Number.isNaN(expiresMs)) {
    return 0;
  }
  return Math.max(0, Math.floor((expiresMs - nowMs) / 1000));
}

export function decisionBadgeClass(decision: string, isError = false): string {
  const upper = (decision || "").toUpperCase();
  if (isError || upper.includes("DENIED") || upper.includes("ERROR") || upper.includes("BLOCKED") || upper.includes("REJECT")) {
    return "border-rose-500/40 bg-rose-500/15 text-rose-300";
  }
  if (upper.includes("CHALLENGED") || upper.includes("PENDING") || upper.includes("EXPIRED")) {
    return "border-amber-500/40 bg-amber-500/15 text-amber-300";
  }
  if (upper.includes("ALLOWED") || upper.includes("APPROVED") || upper.includes("OK") || upper.includes("SUCCESS")) {
    return "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
  }
  return "border-sky-500/40 bg-sky-500/15 text-sky-300";
}

export function formatCategoryLabel(category: string): string {
  return category.replace(/_/g, " ");
}
