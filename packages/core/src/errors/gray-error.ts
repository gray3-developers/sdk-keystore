export class GrayError extends Error {
  readonly code: string;
  readonly retryable: boolean;
  readonly httpStatus: number;

  constructor(input: {
    code: string;
    message: string;
    retryable?: boolean;
    httpStatus?: number;
    cause?: unknown;
  }) {
    super(
      input.message,
      input.cause !== undefined ? { cause: input.cause } : undefined,
    );
    this.name = "GrayError";
    this.code = input.code;
    this.retryable = input.retryable ?? false;
    this.httpStatus = input.httpStatus ?? statusForCode(input.code);
  }
}

function statusForCode(code: string): number {
  switch (code) {
    case "unauthorized":
    case "revoked_secret":
      return 401;
    case "credits_exhausted":
    case "card_required":
      return 402;
    case "forbidden":
    case "blacklisted":
    case "account_restricted":
    case "plan_chain_denied":
    case "plan_feature_denied":
    case "chain_disabled":
      return 403;
    case "not_found":
      return 404;
    case "gone":
      return 410;
    case "plan_limit_orgs":
    case "plan_limit_projects":
    case "needs_wallet_sync":
    case "conflict":
      return 409;
    case "invalid_argument":
    case "unsupported_capability":
    case "prices_batch_limit":
      return 400;
    case "provider_unavailable":
    case "defi_unavailable":
    case "prices_unavailable":
    case "portfolio_unavailable":
    case "activity_unavailable":
    case "nft_unavailable":
    case "swap_unavailable":
    case "gas_unavailable":
    case "tx_unavailable":
      return 503;
    case "rate_limit_exceeded":
      return 429;
    case "internal":
      return 500;
    case "not_implemented":
      return 501;
    default:
      return 400;
  }
}

export function isGrayError(err: unknown): err is GrayError {
  if (err instanceof GrayError) return true;
  // Duck-type: provider packages may load a different @gray3/core copy.
  if (!err || typeof err !== "object") return false;
  const e = err as Record<string, unknown>;
  return (
    e.name === "GrayError" &&
    typeof e.code === "string" &&
    typeof e.message === "string"
  );
}

/** Map a Gray error code to HTTP status (works across package copies). */
export function httpStatusForGrayError(err: {
  code: string;
  httpStatus?: number;
}): number {
  if (typeof err.httpStatus === "number" && err.httpStatus > 0) {
    return err.httpStatus;
  }
  return statusForCode(err.code);
}
