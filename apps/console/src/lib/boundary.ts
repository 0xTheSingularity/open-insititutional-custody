/**
 * The console's same-origin request boundary, shared by `src/proxy.ts` and
 * both API route handlers.
 *
 * Returns true only when the `Host` is `127.0.0.1` or `localhost` on the
 * console port (`OIC_CONSOLE_ORIGIN`, default 4174), any `Origin` matches
 * that host, the request is not `Sec-Fetch-Site: cross-site`, and every
 * method other than GET/HEAD carries `X-OIC-Console: 1`. With `demo` (the
 * hosted sample) any host is accepted, but `Origin` must still match it.
 * `OIC_CONSOLE_PUBLIC_ORIGIN` (such as an Amp portal or a Codespaces
 * forwarded port) adds exactly one more origin: its host is accepted in
 * `Host` and the full origin, scheme included, in `Origin`.
 * This blocks DNS rebinding and CSRF from browsers; it is not
 * authentication, and local processes can still reach the server.
 * Test: "direct API calls reject cross-origin access, DNS rebinding, and
 * CSRF without writing" in `tests/console.test.ts`.
 */
export function consoleRequestAllowed(request: Request, demo = false): boolean {
  const port =
    new URL(process.env.OIC_CONSOLE_ORIGIN ?? "http://127.0.0.1:4174").port ||
    "80";
  const hosts = [`127.0.0.1:${port}`, `localhost:${port}`];
  const host = request.headers.get("host");
  const origins = demo
    ? [`${new URL(request.url).protocol}//${host}`]
    : hosts.map((host) => `http://${host}`);
  const configured = process.env.OIC_CONSOLE_PUBLIC_ORIGIN;
  if (configured) {
    const url = new URL(configured);
    hosts.push(url.host);
    origins.push(url.origin);
  }
  const origin = request.headers.get("origin");
  return (
    host !== null &&
    (demo || hosts.includes(host)) &&
    (origin === null || origins.includes(origin)) &&
    request.headers.get("sec-fetch-site") !== "cross-site" &&
    (["GET", "HEAD"].includes(request.method) ||
      request.headers.get("x-oic-console") === "1")
  );
}
