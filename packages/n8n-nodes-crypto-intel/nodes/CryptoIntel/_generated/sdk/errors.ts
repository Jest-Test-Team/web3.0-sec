// GENERATED: vendored from packages/sdk-typescript/src/errors.ts. Do not edit.
/** Normalized upstream error. */
export class ProviderError extends Error {
  readonly provider: string;
  readonly status: number;
  readonly code: string;
  readonly requestId?: string;
  readonly retryAfterSeconds?: number;
  constructor(init: { provider: string; status?: number; code: string; message?: string; requestId?: string; retryAfterSeconds?: number }) {
    super(`intel: ${init.provider}: ${init.code}${init.status ? ` (HTTP ${init.status})` : ""}${init.message ? `: ${init.message}` : ""}${init.requestId ? ` [request ${init.requestId}]` : ""}`);
    this.name = "ProviderError";
    this.provider = init.provider;
    this.status = init.status ?? 0;
    this.code = init.code;
    this.requestId = init.requestId;
    this.retryAfterSeconds = init.retryAfterSeconds;
  }
  get retryable(): boolean {
    return [429, 502, 503, 504].includes(this.status);
  }
}

/** The provider does not implement the operation or chain. */
export class UnsupportedError extends Error {
  constructor(message = "intel: operation not supported by provider") {
    super(message);
    this.name = "UnsupportedError";
  }
}

/** The Credit Guard rejected a call that would exceed the budget. */
export class BudgetExceededError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BudgetExceededError";
  }
}
