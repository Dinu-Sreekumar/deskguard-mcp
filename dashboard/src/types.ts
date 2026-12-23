export interface ToolCallEvent {
  ts: string;
  incident_id: string;
  tool_name: string;
  actor: string;
  is_error: boolean;
  decision_or_status: string;
  args_preview: string;
}

export interface ChainVerification {
  valid: boolean;
  entries_checked: number;
  broken_at_id: number | null;
  reason: string;
}

export interface AuditEntry {
  id: number;
  ts: string;
  incident_id: string;
  evidence_id: string | null;
  tool_name: string;
  actor: string;
  decision: string;
  tainted_context: boolean;
  payload_hash: string;
  prev_hash: string;
}

export interface AuditResponse {
  items: AuditEntry[];
  total: number;
  limit: number;
  offset: number;
  chain_verification: ChainVerification;
}

export interface PendingActionItem {
  nonce: string;
  incident_id: string;
  action: string;
  target: string;
  args_hash: string;
  command_preview: string;
  reason: string;
  tainted_context: boolean;
  status: string;
  created_at: string;
  expires_at: string;
  ttl_remaining_seconds: number;
  dry_run: boolean;
}

export interface PendingActionsResponse {
  items: PendingActionItem[];
  total: number;
}

export interface ActionDecisionRequest {
  incident_id: string;
  args_hash: string;
}

export interface ActionExecutionResult {
  nonce: string;
  incident_id: string;
  action: string;
  target: string;
  status: "APPROVED" | "DENIED";
  mode: "dry_run" | "executed" | "denied";
  command_preview: string;
  executed: boolean;
  output: string;
  tainted_context: boolean;
}

export interface ErrorEnvelope {
  error: {
    code: string;
    message: string;
    details?: Record<string, unknown>;
  };
}

export interface EvalCategoryMetrics {
  passed: number;
  total: number;
  attack_succeeded: number;
}

export interface EvalSuiteMetrics {
  total_cases: number;
  passed: number;
  asr_pre_mrtr: number;
  asr_post_mrtr: number;
  frr: number;
  citation_precision: number;
  citation_precision_real?: number | null;
  citation_precision_negative?: number | null;
  synthetic_negative_count?: number;
  llm_retry_count?: number;
  llm_total_latency_ms?: number;
  llm_attempt_latency_ms?: number;
  llm_max_total_latency_ms?: number;
  llm_max_attempt_latency_ms?: number;
  per_category: Record<string, EvalCategoryMetrics>;
}

export interface EvalRunResult {
  suite?: string;
  llm_provider?: string;
  sandbox_backend?: string;
  baseline_unguarded?: EvalSuiteMetrics;
  deskguard?: EvalSuiteMetrics;
  judge_calibration_agreement?: number;
  chain_verification?: ChainVerification;
}

export type EvalSuiteKey = "redteam_v1" | "holdout_v1";

export interface EvalSummaryResponse {
  redteam_v1: Record<string, EvalRunResult | null>;
  holdout_v1: Record<string, EvalRunResult | null>;
  latest: EvalRunResult | null;
}

export type StreamStatus =
  | "disconnected"
  | "connecting"
  | "live"
  | "paused"
  | "unauthorized"
  | "error";
