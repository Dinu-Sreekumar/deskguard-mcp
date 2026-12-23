import type {
  ActionDecisionRequest,
  ActionExecutionResult,
  AuditResponse,
  ErrorEnvelope,
  EvalSummaryResponse,
  PendingActionsResponse,
  StreamStatus,
  ToolCallEvent,
} from "./types";

const TOKEN_STORAGE_KEY = "deskguard_bearer_token";

export function loadSessionToken(): string {
  try {
    return sessionStorage.getItem(TOKEN_STORAGE_KEY) ?? "";
  } catch {
    return "";
  }
}

export function saveSessionToken(token: string): void {
  try {
    const trimmed = token.trim();
    if (trimmed) {
      sessionStorage.setItem(TOKEN_STORAGE_KEY, trimmed);
    } else {
      sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    return;
  }
}

export function clearSessionToken(): void {
  try {
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  } catch {
    return;
  }
}

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

function authHeaders(token: string, extra?: Record<string, string>): HeadersInit {
  return {
    Authorization: `Bearer ${token}`,
    ...extra,
  };
}

async function parseErrorResponse(response: Response): Promise<ApiError> {
  try {
    const payload = (await response.json()) as Partial<ErrorEnvelope>;
    if (payload.error && typeof payload.error.message === "string") {
      return new ApiError(
        response.status,
        payload.error.code || `HTTP_${response.status}`,
        payload.error.message,
      );
    }
  } catch {
    return new ApiError(
      response.status,
      `HTTP_${response.status}`,
      response.statusText || "Request failed",
    );
  }
  return new ApiError(
    response.status,
    `HTTP_${response.status}`,
    response.statusText || "Request failed",
  );
}

async function requestJson<T>(
  url: string,
  token: string,
  init?: RequestInit,
): Promise<T> {
  const response = await fetch(url, {
    ...init,
    headers: authHeaders(
      token,
      init?.headers as Record<string, string> | undefined,
    ),
  });
  if (!response.ok) {
    throw await parseErrorResponse(response);
  }
  return (await response.json()) as T;
}

export async function fetchAudit(
  token: string,
  params: { limit: number; offset: number; incidentId?: string },
  signal?: AbortSignal,
): Promise<AuditResponse> {
  const query = new URLSearchParams({
    limit: String(params.limit),
    offset: String(params.offset),
  });
  if (params.incidentId && params.incidentId.trim()) {
    query.set("incident_id", params.incidentId.trim());
  }
  return requestJson<AuditResponse>(`/api/audit?${query.toString()}`, token, {
    signal,
  });
}

export async function fetchPendingActions(
  token: string,
  status: "PENDING" | "ALL" = "PENDING",
  signal?: AbortSignal,
): Promise<PendingActionsResponse> {
  const query = new URLSearchParams({ status });
  return requestJson<PendingActionsResponse>(
    `/api/pending-actions?${query.toString()}`,
    token,
    { signal },
  );
}

export async function decidePendingAction(
  token: string,
  nonce: string,
  decision: "confirm" | "deny",
  body: ActionDecisionRequest,
): Promise<ActionExecutionResult> {
  return requestJson<ActionExecutionResult>(
    `/api/pending-actions/${encodeURIComponent(nonce)}/${decision}`,
    token,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    },
  );
}

export async function fetchEvalSummary(
  token: string,
  signal?: AbortSignal,
): Promise<EvalSummaryResponse> {
  return requestJson<EvalSummaryResponse>("/api/eval-summary", token, {
    signal,
  });
}

function isToolCallEvent(value: unknown): value is ToolCallEvent {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const obj = value as Record<string, unknown>;
  return (
    typeof obj.ts === "string" &&
    typeof obj.incident_id === "string" &&
    typeof obj.tool_name === "string" &&
    typeof obj.actor === "string" &&
    typeof obj.is_error === "boolean" &&
    typeof obj.decision_or_status === "string" &&
    typeof obj.args_preview === "string"
  );
}

function parseSseFrame(
  rawFrame: string,
  onToolCall: (event: ToolCallEvent) => void,
): void {
  const lines = rawFrame.split(/\r?\n/);
  let eventName = "message";
  const dataLines: string[] = [];

  for (const line of lines) {
    if (!line || line.startsWith(":")) {
      continue;
    }
    const colonIdx = line.indexOf(":");
    const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
    const rawValue = colonIdx === -1 ? "" : line.slice(colonIdx + 1);
    const value = rawValue.startsWith(" ") ? rawValue.slice(1) : rawValue;

    if (field === "event") {
      eventName = value;
    } else if (field === "data") {
      dataLines.push(value);
    }
  }

  if (dataLines.length === 0 || eventName !== "tool_call") {
    return;
  }

  try {
    const parsed: unknown = JSON.parse(dataLines.join("\n"));
    if (!isToolCallEvent(parsed)) {
      return;
    }
    onToolCall(parsed);
  } catch {
    return;
  }
}

export function startEventStream(options: {
  token: string;
  onEvent: (event: ToolCallEvent) => void;
  onStatus: (status: StreamStatus, detail?: string) => void;
  onUnauthorized: () => void;
}): () => void {
  const { token, onEvent, onStatus, onUnauthorized } = options;
  let stopped = false;
  let activeController: AbortController | null = null;
  let retryTimer: number | null = null;

  const scheduleReconnect = () => {
    if (stopped) {
      return;
    }
    retryTimer = window.setTimeout(() => {
      void connect();
    }, 3000);
  };

  const connect = async () => {
    if (stopped) {
      return;
    }
    activeController = new AbortController();
    onStatus("connecting");

    try {
      const response = await fetch("/api/stream", {
        method: "GET",
        headers: authHeaders(token, {
          Accept: "text/event-stream",
          "Cache-Control": "no-cache",
        }),
        signal: activeController.signal,
      });

      if (response.status === 401) {
        onStatus("unauthorized", "Bearer token rejected by server");
        onUnauthorized();
        return;
      }

      if (!response.ok || !response.body) {
        const err = await parseErrorResponse(response);
        onStatus("error", `${err.code}: ${err.message}`);
        scheduleReconnect();
        return;
      }

      onStatus("live");

      const reader = response.body.getReader();
      const decoder = new TextDecoder("utf-8");
      let buffer = "";

      while (!stopped) {
        const { value, done } = await reader.read();
        if (done) {
          break;
        }
        buffer += decoder.decode(value, { stream: true });
        const boundaryRegex = /\r?\n\r?\n/;
        let match = boundaryRegex.exec(buffer);
        while (match !== null) {
          const frame = buffer.slice(0, match.index);
          buffer = buffer.slice(match.index + match[0].length);
          if (frame.trim()) {
            parseSseFrame(frame, onEvent);
          }
          match = boundaryRegex.exec(buffer);
        }
      }

      if (!stopped) {
        onStatus("error", "Stream closed, reconnecting...");
        scheduleReconnect();
      }
    } catch (err) {
      if (stopped || activeController?.signal.aborted) {
        return;
      }
      const message = err instanceof Error ? err.message : "Stream connection lost";
      onStatus("error", message);
      scheduleReconnect();
    }
  };

  void connect();

  return () => {
    stopped = true;
    if (retryTimer !== null) {
      window.clearTimeout(retryTimer);
      retryTimer = null;
    }
    if (activeController) {
      activeController.abort();
      activeController = null;
    }
  };
}
