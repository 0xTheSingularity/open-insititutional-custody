/**
 * Browser client for the custody bridge, `/custody-api/v1/*`
 * (`custody-server.ts`).
 *
 * Use `custodyRequest(path, { method, body, idempotencyKey })` and pass the
 * result through a `read*` validator in `custody-model.ts` before showing
 * it. Pass the intent id as `idempotencyKey` when creating an intent so a
 * repeated request cannot create a second payment. Never retry a POST that
 * threw with `outcomeUnknown`: reload intents and operations first.
 * Tests: `tests/custody.test.ts`.
 */

/** A refused or unreadable custody reply. `status` is null when no reply
 * arrived; `outcomeUnknown` is true for any POST that did not complete. */
export class CustodyRequestError extends Error {
  constructor(
    message: string,
    readonly status: number | null,
    readonly outcomeUnknown: boolean,
  ) {
    super(message);
  }
}

/** True only when the service clearly refused. No reply, a 5xx or an
 * unreadable success may still have acted, so its outcome is unknown. */
export function wasRefused(error: unknown): boolean {
  return (
    error instanceof CustodyRequestError &&
    error.status !== null &&
    error.status >= 400 &&
    error.status < 500
  );
}

/** Send one request through the custody bridge with the console CSRF
 * header; returns the parsed JSON, or throws {@link CustodyRequestError}
 * for a non-2xx, unparsable, or missing reply (35 s timeout). */
export async function custodyRequest(
  path: string,
  options: {
    method?: "GET" | "POST";
    body?: unknown;
    idempotencyKey?: string;
  } = {},
): Promise<unknown> {
  const method = options.method ?? "GET";
  let response: Response;
  try {
    response = await fetch(`/custody-api/v1/${path}`, {
      method,
      headers: {
        "Content-Type": "application/json",
        "X-OIC-Console": "1",
        ...(options.idempotencyKey
          ? { "Idempotency-Key": options.idempotencyKey }
          : {}),
      },
      body:
        options.body === undefined ? undefined : JSON.stringify(options.body),
      cache: "no-store",
      signal: AbortSignal.timeout(35000),
    });
  } catch {
    throw new CustodyRequestError(
      "The local custody service did not acknowledge this request. Inspect saved intent and operation records before repeating an action.",
      null,
      method === "POST",
    );
  }
  const value: unknown = await response.json().catch(() => null);
  if (!response.ok || value === null) {
    const error =
      value &&
      typeof value === "object" &&
      "error" in value &&
      typeof value.error === "string"
        ? value.error
        : "The custody response was not readable. Reload authoritative state before acting.";
    throw new CustodyRequestError(error, response.status, method === "POST");
  }
  return value;
}
