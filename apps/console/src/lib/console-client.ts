/**
 * Browser client for `/console-api/v1/*`.
 *
 * Use `consoleApi<T>(path, method, body)` from client components. It sends
 * the `X-OIC-Console` header the CSRF boundary requires, sends the session
 * cookie same-origin, and throws {@link ConsoleRequestError} with the
 * server's message and status on any non-2xx reply or lost acknowledgement
 * (status `undefined`: reload state before repeating a write).
 */
import type { Capability, Principal } from "./auth";

/** A refused or unacknowledged console request; `status` is undefined when
 * no reply arrived, so the write's outcome is unknown. */
export class ConsoleRequestError extends Error {
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message);
  }
}

/** Call `/console-api/v1/<path>` and return the parsed JSON reply as `T`.
 * The reply is not validated; callers trust only what the server checks. */
export async function consoleApi<T>(
  path: string,
  method = "GET",
  body?: unknown,
): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/console-api/v1/${path}`, {
      method,
      headers: { "Content-Type": "application/json", "X-OIC-Console": "1" },
      body:
        method === "GET" ? undefined : JSON.stringify(body === undefined ? {} : body),
      cache: "no-store",
      signal: AbortSignal.timeout(30000),
    });
  } catch {
    throw new ConsoleRequestError(
      "The service did not acknowledge this request. Reload saved state to check the outcome before trying again.",
    );
  }
  if (!response.ok) {
    const error = (await response.json().catch(() => null)) as {
      error?: string;
    } | null;
    throw new ConsoleRequestError(
      error?.error ?? `Request not completed (${response.status}).`,
      response.status,
    );
  }
  return response.json() as Promise<T>;
}

/** Whether the signed-in person holds `capability`; false when signed out. */
export function can(principal: Principal | null, capability: Capability) {
  return Boolean(principal?.capabilities.includes(capability));
}

export type { Principal, Capability };
