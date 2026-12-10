/**
 * JSON shapes of the console's own API (`server.ts`):
 * `GET /console-api/v1/setup` returns a {@link Snapshot}, `POST
 * inventory/preview` returns a {@link Preview}, and `PUT workspace` and `PUT
 * inventory` save a {@link Setup}. These are console metadata, never custody
 * authority. Tests: `tests/console.test.ts`.
 */
import type { SampleTreasury } from "./sample-treasury";

/** One watch-only public address in the saved inventory. */
export type Address = {
  network: string;
  address: string;
  label: string;
  imported_at: number;
};

/** Saved workspace metadata; `revision` must be echoed on every write. */
export type Setup = {
  revision: number;
  workspace_name: string | null;
  inventory: Address[];
  updated_at: number;
};

/** Everything the setup and readiness screens show. `production_ready` is
 * always false and `blockers` say why. */
export type Snapshot = {
  schema_version: 1;
  environment: "test";
  mode: "local" | "demo";
  local_only: boolean;
  setup: Setup;
  sample_treasury: SampleTreasury | null;
  preflight: {
    os: string;
    architecture: string;
    version: string;
    /** Local mode: the state database opened and took a write lock for this request. */
    durable_state: boolean;
    /** Whether the server holds the local custody API origin and bearer. Not a reachability check. */
    custody_bridge: "configured" | "not_configured" | "disabled";
    /** Origin of the stack's browser approver, from OIC_CONSOLE_APPROVER_ORIGIN
     * (an Amp portal or other public URL), else the loopback default. */
    approver_origin: string;
    release_signature_verified: false;
  };
  production_ready: false;
  blockers: { title: string; reason: string }[];
};

/** Result of checking a CSV of public addresses before importing it; only
 * `valid` rows are importable. */
export type Preview = {
  importable: number;
  excluded: number;
  rows: {
    row: number;
    network: string;
    address: string;
    label: string;
    status: "valid" | "invalid" | "duplicate" | "unsupported";
    reason: string;
  }[];
};
