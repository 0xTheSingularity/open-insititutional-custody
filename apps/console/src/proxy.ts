import { NextResponse, type NextRequest } from "next/server";
import { consoleRequestAllowed } from "./lib/boundary";

/**
 * Next.js proxy (middleware) for every page and API request: refuses a
 * request outside the {@link consoleRequestAllowed} boundary with 403, then
 * sets a per-request nonce Content-Security-Policy (`frame-ancestors
 * 'none'`) and `Cache-Control: no-store`. `src/app/layout.tsx` reads the
 * nonce from the `x-nonce` header.
 */
export function proxy(request: NextRequest) {
  if (!consoleRequestAllowed(request, process.env.OIC_CONSOLE_DEMO === "1")) {
    return NextResponse.json(
      { error: "Console request origin is not allowed." },
      { status: 403 },
    );
  }
  const nonce = btoa(crypto.randomUUID());
  const development = process.env.NODE_ENV !== "production";
  // The super wallet device is WebAssembly; allow compiling it on /wallet only.
  const wasm = /^\/wallet(\/|$)/.test(request.nextUrl.pathname) ? " 'wasm-unsafe-eval'" : "";
  const csp = `default-src 'self'; script-src 'self' 'nonce-${nonce}'${wasm}${development ? " 'unsafe-eval'" : ""}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'${development ? " ws://127.0.0.1:* ws://localhost:*" : ""}; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`;
  const headers = new Headers(request.headers);
  headers.set("Content-Security-Policy", csp);
  headers.set("x-nonce", nonce);
  const response = NextResponse.next({ request: { headers } });
  response.headers.set("Content-Security-Policy", csp);
  response.headers.set("Cache-Control", "no-store");
  return response;
}

/** Run on everything except Next's static assets and the favicon. */
export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
