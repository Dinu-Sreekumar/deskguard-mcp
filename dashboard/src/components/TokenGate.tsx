import { useEffect, useRef, useState, type FormEvent } from "react";
import { KeyRound, ShieldAlert, ShieldCheck, X } from "lucide-react";

interface TokenGateProps {
  initialToken: string;
  authError: string | null;
  dismissible: boolean;
  onSave: (token: string) => void;
  onClear: () => void;
  onDismiss?: () => void;
}

export function TokenGate({
  initialToken,
  authError,
  dismissible,
  onSave,
  onClear,
  onDismiss,
}: TokenGateProps) {
  const [value, setValue] = useState(initialToken);
  const dialogRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && dismissible && onDismiss) {
        event.preventDefault();
        onDismiss();
        return;
      }
      if (event.key !== "Tab" || !dialogRef.current) {
        return;
      }
      const focusable = Array.from(
        dialogRef.current.querySelectorAll<HTMLElement>(
          'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])',
        ),
      );
      if (focusable.length === 0) {
        return;
      }
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const active = document.activeElement as HTMLElement | null;
      if (event.shiftKey) {
        if (!active || active === first || !dialogRef.current.contains(active)) {
          event.preventDefault();
          last.focus();
        }
      } else if (!active || active === last || !dialogRef.current.contains(active)) {
        event.preventDefault();
        first.focus();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [dismissible, onDismiss]);

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmed = value.trim();
    if (!trimmed) {
      return;
    }
    onSave(trimmed);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="token-gate-title"
        className="w-full max-w-md rounded-xl border border-borderline bg-surface p-6 shadow-2xl"
      >
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-cyan-300">
              <KeyRound className="h-5 w-5" />
            </div>
            <div>
              <h2 id="token-gate-title" className="text-base font-semibold text-slate-100">
                SOC Console Authentication
              </h2>
              <p className="text-xs text-slate-400">
                Stored in sessionStorage only. Never sent in URLs.
              </p>
            </div>
          </div>
          {dismissible && onDismiss && (
            <button
              type="button"
              onClick={onDismiss}
              className="rounded-md p-1 text-slate-400 transition hover:bg-elevated hover:text-slate-200"
              aria-label="Close token dialog"
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>

        {authError && (
          <div className="mt-4 flex items-start gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-200">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
            <span>{authError}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div>
            <label
              htmlFor="bearer-token-input"
              className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400"
            >
              Bearer Token
            </label>
            <input
              id="bearer-token-input"
              type="password"
              autoFocus
              autoComplete="off"
              value={value}
              onChange={(event) => setValue(event.target.value)}
              placeholder="Enter DeskGuard server bearer token"
              className="w-full rounded-lg border border-borderline bg-obsidian px-3 py-2.5 font-mono text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500/60 focus:outline-none focus:ring-1 focus:ring-cyan-500/40"
            />
          </div>

          <div className="flex items-center justify-between gap-2 pt-1">
            {initialToken ? (
              <button
                type="button"
                onClick={onClear}
                className="rounded-lg border border-borderline px-3 py-2 text-xs font-medium text-slate-300 transition hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-200"
              >
                Clear Session
              </button>
            ) : (
              <span className="flex items-center gap-1.5 text-[11px] text-slate-400">
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-500/70" />
                Authorization header only
              </span>
            )}
            <button
              type="submit"
              disabled={!value.trim()}
              className="rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Connect
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
