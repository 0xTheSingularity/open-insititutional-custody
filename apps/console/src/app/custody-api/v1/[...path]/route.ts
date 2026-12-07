// Route handler for `/custody-api/v1/*`: GET and POST go to `handleCustody`
// in `src/lib/custody-server.ts`, which documents the allowlist and checks.
import { handleCustody } from "@/lib/custody-server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const GET = (request: Request) => handleCustody(request);
export const POST = (request: Request) => handleCustody(request);
