import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { test } from "node:test";
import { nextSetupJob, proposerState, transferProgress } from "../src/lib/journey";
import { lifecycles } from "../src/lib/custody-model";
import { screenFor, screens } from "../src/lib/navigation";

test("an admin who cannot propose is never sent to the transfer form", () => {
  const admin = { funded: true, settled: false, mayPropose: false };
  assert.equal(nextSetupJob({ ...admin, proposer: "none" }), "invite");
  assert.equal(nextSetupJob({ ...admin, proposer: "invited" }), "accept");
  assert.equal(nextSetupJob({ ...admin, proposer: "active" }), "ask");
  assert.equal(nextSetupJob({ ...admin, proposer: "unknown" }), "ask");
  assert.equal(nextSetupJob({ ...admin, mayPropose: true, proposer: "active" }), "send");
  assert.equal(nextSetupJob({ ...admin, funded: false, proposer: "none" }), "fund");
  assert.equal(nextSetupJob({ ...admin, funded: false, settled: true, proposer: "none" }), "done");
});

test("a disabled proposer does not count", () => {
  assert.equal(proposerState([{ roles: ["treasury_operator"], status: "disabled" }]), "none");
  assert.equal(proposerState([{ roles: ["security_admin"], status: "active" }]), "none");
  assert.equal(proposerState([{ roles: ["treasury_operator"], status: "invited" }]), "invited");
});

test("transfer progress names the next person and never calls an uncertain transfer finished", () => {
  const t = { lifecycle: "AWAITING_APPROVAL", cancelled: false, canDispatch: true, approvals: 0, required: 1 };
  assert.equal(transferProgress(t).at, 1);
  assert.equal(transferProgress({ ...t, approvals: 1 }).at, 2);
  assert.equal(transferProgress({ ...t, required: null }).stopped, true);
  assert.equal(transferProgress({ ...t, cancelled: true, canDispatch: false }).stopped, true);
  for (const lifecycle of lifecycles) {
    const p = transferProgress({ ...t, lifecycle, canDispatch: false });
    assert.equal(p.at === 4, lifecycle === "FINALIZED_SUCCESS", lifecycle);
  }
  for (const lifecycle of ["ISSUANCE_UNKNOWN", "SUBMISSION_UNKNOWN", "SIGNING", "REORGED"])
    assert.match(transferProgress({ ...t, lifecycle, canDispatch: false }).next, /[Dd]o not/);
});

test("every path finds its own screen, and groups stay together", () => {
  assert.equal(screenFor("/setup/networks").label, "Networks");
  assert.equal(screenFor("/setup").label, "Getting started");
  assert.equal(screenFor("/cases/case:1").label, "Operations");
  assert.equal(screenFor("/transfers/new").label, "Transfers");
  assert.equal(screens.length, 18);
  const groups = screens.map((s) => s.group).filter((g, i, all) => g !== all[i - 1]);
  assert.equal(new Set(groups).size, groups.length);
  assert.ok(existsSync(new URL("../src/app/guide/page.tsx", import.meta.url)));
});
