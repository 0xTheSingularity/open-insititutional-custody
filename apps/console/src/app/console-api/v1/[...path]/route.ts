// Route handler for `/console-api/v1/*`: every method goes to `handle` in
// `src/lib/server.ts`, which documents the routes, checks, and refusals.
import { handle } from "../../../../lib/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const GET = (request: Request) => handle(request);
export const POST = (request: Request) => handle(request);
export const PUT = (request: Request) => handle(request);
