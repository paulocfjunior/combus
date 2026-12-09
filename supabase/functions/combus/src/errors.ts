/** An error whose code and message are safe to show to the caller. */
export class BusError extends Error {
  constructor(public code: BusErrorCode, message: string) {
    super(message);
  }
}

export type BusErrorCode =
  | "not_found"
  | "forbidden"
  | "invalid"
  | "conflict"
  | "rate_limited"
  | "insufficient_scope"
  | "unauthenticated";
