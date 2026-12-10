"use client";

/**
 * Approve tab ("Approve this signature"): polls `GET users/{root}/sessions`
 * every 2 s and shows each `open` step as the device checked it
 * (`inspect_open`). Approving runs ONE `navigator.credentials.get` whose
 * challenge is the step's statement (with the PRF salt when the passkey is
 * also the share factor), then `UserSecret.from_prf_output` →
 * `DeviceSession.open` → `opened_reply`. `release` and `abort` steps of
 * sessions opened on this page are answered automatically. Not audited;
 * never use with real funds.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { Check, CircleSlash, PenLine, X } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  cosigners,
  parseSteps,
  unavailable,
  walletRequest,
  type EnrolledUser,
  type SessionStep,
  type Unavailable,
} from "@/lib/super-wallet";
import {
  deviceError,
  fromHex,
  getPasskey,
  loadDevice,
  secretFromPasskey,
  secretFromWallet,
  type Assertion,
  type DeviceModule,
  type DeviceSession,
  type UserSecret,
} from "./device";
import { Facts, LoadingCard, Outcome, Reason, StateCard, short, type WalletContext } from "./shared";

type Check = {
  session_id: string;
  statement: string;
  party: { nonce_slot: { network: string; account: string; nonce: number }; operation: string };
  payload: { message_or_digest: string; native_signing_context: string; required_key_id: string };
  validators: string[];
};
type Result = { session_id: string; outcome: "Signed" | "Refused" | "Aborted"; at: number; note?: string };

// The page's device session for the current share (`point`, its user
// point): new sessions open in it. `owner` maps each session this page
// answered "open" for to the device session holding its nonces, so its
// release still works after a rotation or recovery replaced `session`.
// Release steps of any other session belong to another page and are left
// unanswered, so a second Approve tab cannot refuse (and end) a session it
// did not open. Every device session is freed once nothing uses it.
const page: { root: string | null; session: DeviceSession | null; point: string | null; owner: Map<string, DeviceSession> } = {
  root: null,
  session: null,
  point: null,
  owner: new Map(),
};
/** Free `session` unless it is current or an opened session still needs it. */
function retire(session: DeviceSession) {
  if (session !== page.session && ![...page.owner.values()].includes(session)) session.free();
}
function freeAll() {
  for (const session of new Set([page.session, ...page.owner.values()])) session?.free();
  page.session = null;
  page.point = null;
  page.owner = new Map();
}
if (typeof window !== "undefined") window.addEventListener("pagehide", freeAll);

/** The transfer amount and asset of an open step, where the materials say. */
function transfer(raw: Record<string, unknown>): { amount: string; asset: string; to: string } | null {
  try {
    const open = (raw.step as { open: { materials: Record<string, Record<string, unknown>> } }).open;
    const op = (open.materials.intent.operation as { asset_transfer?: { amount_base_units: string } }).asset_transfer;
    const asset = open.materials.asset as { symbol: string; decimals: number };
    const destination = open.materials.destination as { address_display?: string; destination_id?: string };
    if (!op || !/^\d+$/.test(op.amount_base_units)) return null;
    const digits = op.amount_base_units.padStart(asset.decimals + 1, "0");
    const whole = asset.decimals ? digits.slice(0, -asset.decimals) : digits;
    const fraction = asset.decimals ? digits.slice(-asset.decimals).replace(/0+$/, "") : "";
    return {
      amount: `${whole}${fraction ? `.${fraction}` : ""}`,
      asset: asset.symbol,
      to: destination.address_display ?? destination.destination_id ?? "",
    };
  } catch {
    return null;
  }
}

const refused = (detail: string) => ({ refused: { error: { code: "APPROVAL_REQUIRED", detail } } });

/** The Approve tab. */
export function ApproveTab({ ctx, user }: { ctx: WalletContext; user: EnrolledUser }) {
  const [steps, setSteps] = useState<SessionStep[] | null>(null);
  const [checks, setChecks] = useState<Record<string, Check | { error: string }>>({});
  const [results, setResults] = useState<Result[]>([]);
  const [state, setState] = useState<Unavailable | null>(null);
  const [working, setWorking] = useState<string | null>(null);
  const [error, setError] = useState("");
  const answering = useRef(new Set<string>());
  const root = user.root_id;
  const viewJson = JSON.stringify(user.view);

  const record = (r: Omit<Result, "at">) =>
    setResults((list) => [{ ...r, at: Date.now() }, ...list.filter((x) => x.session_id !== r.session_id)].slice(0, 20));

  const answer = useCallback(
    async (id: string, reply: unknown) =>
      walletRequest(`users/${root}/sessions/${encodeURIComponent(id)}`, { method: "POST", body: reply }),
    [root],
  );

  const poll = useCallback(async () => {
    if (!ctx.canRelay) return;
    try {
      const list = parseSteps(await walletRequest(`users/${root}/sessions`));
      setSteps(list);
      setState(null);
      if (page.root !== root) {
        freeAll();
        page.root = root;
      }
      const device = list.length ? await loadDevice() : null;
      for (const step of list) {
        if (answering.current.has(step.session_id)) continue;
        if (step.kind === "open") {
          setChecks((c) => {
            if (c[step.session_id]) return c;
            try {
              return { ...c, [step.session_id]: JSON.parse(device!.inspect_open(viewJson, JSON.stringify(step.raw))) as Check };
            } catch (e) {
              return { ...c, [step.session_id]: { error: deviceError(e).message } };
            }
          });
          continue;
        }
        // Another page opened this session: its release is that page's to answer.
        const owner = page.owner.get(step.session_id);
        if (step.kind !== "abort" && !owner) continue;
        // Release and abort steps are answered without asking again.
        answering.current.add(step.session_id);
        try {
          if (step.kind === "abort") {
            const reply = owner ? JSON.parse(owner.abort(step.session_id)) : "aborted";
            page.owner.delete(step.session_id);
            if (owner) retire(owner);
            await answer(step.session_id, reply);
            record({ session_id: step.session_id, outcome: "Aborted" });
          } else if (owner) {
            let reply: unknown;
            try {
              reply = JSON.parse(owner.release(JSON.stringify(step.raw)));
            } catch (e) {
              const err = deviceError(e);
              reply = { refused: { error: { code: err.code, detail: err.message } } };
            }
            page.owner.delete(step.session_id);
            retire(owner);
            await answer(step.session_id, reply);
            record({
              session_id: step.session_id,
              outcome: (reply as { released?: unknown }).released ? "Signed" : "Refused",
            });
          }
        } catch (e) {
          setError(e instanceof Error ? e.message : deviceError(e).message);
        } finally {
          answering.current.delete(step.session_id);
        }
      }
    } catch (e) {
      setState(unavailable(e));
      setError(e instanceof Error ? e.message : "");
    }
  }, [ctx.canRelay, root, viewJson, answer]);

  useEffect(() => {
    void poll();
    const timer = setInterval(() => void poll(), 2000);
    return () => clearInterval(timer);
  }, [poll]);

  async function approve(step: SessionStep, check: Check) {
    if (!ctx.local || ctx.local.root !== root) return;
    const local = ctx.local;
    setWorking(step.session_id);
    setError("");
    answering.current.add(step.session_id);
    let secret: UserSecret | null = null;
    try {
      const device: DeviceModule = await loadDevice();
      const challenge = fromHex(check.statement);
      let assertion: Assertion;
      const approvalId = local.approvalCredentialId;
      if (local.factor.kind === "passkey" && approvalId && approvalId !== local.factor.credentialId) {
        // After a rotation or recovery the share's passkey differs from the
        // registered approval passkey: approve with that one, then derive.
        assertion = (await getPasskey({ challenge, credentialId: approvalId })).assertion;
        secret = (await secretFromPasskey(device, root, local.factor.credentialId)).secret;
      } else if (local.factor.kind === "passkey") {
        // One prompt: the assertion over the statement and the PRF output.
        const got = await getPasskey({ challenge, credentialId: local.factor.credentialId, salt: device.prf_salt(root) });
        assertion = got.assertion;
        try {
          secret = device.UserSecret.from_prf_output(root, got.prf!);
        } finally {
          got.prf?.fill(0);
        }
      } else {
        assertion = (await getPasskey({ challenge, credentialId: local.approvalCredentialId })).assertion;
        secret = (await secretFromWallet(device, root, ctx.network?.networkId ?? "solana")).secret;
      }
      // A rotation or recovery since the last approval changed the share:
      // open new sessions with it; the old device session stays only for
      // the sessions it opened.
      if (page.session && page.point !== user.view.user_point) {
        const old = page.session;
        page.session = null;
        retire(old);
      }
      if (!page.session) {
        page.session = new device.DeviceSession(secret, viewJson);
        page.point = user.view.user_point;
      }
      secret.free();
      secret = null;
      const session = page.session;
      const opened = JSON.parse(session.open(JSON.stringify(step.raw))) as { round1: unknown };
      page.owner.set(step.session_id, session);
      const reply = device.opened_reply(
        JSON.stringify(opened.round1),
        assertion.authenticatorData,
        assertion.clientDataJSON,
        assertion.signature,
      );
      await answer(step.session_id, JSON.parse(reply));
    } catch (e) {
      const err = deviceError(e);
      setError(e instanceof Error && !(e instanceof DOMException) ? e.message : err.message);
    } finally {
      secret?.free();
      answering.current.delete(step.session_id);
      setWorking(null);
    }
  }

  async function decline(step: SessionStep) {
    setWorking(step.session_id);
    answering.current.add(step.session_id);
    try {
      await answer(step.session_id, refused("The user declined this signature."));
      record({ session_id: step.session_id, outcome: "Refused", note: "Declined" });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      answering.current.delete(step.session_id);
      setWorking(null);
    }
  }

  if (!ctx.canRelay)
    return (
      <StateCard
        kind="forbidden"
        detail="Approving signatures needs transfer.propose (the treasury operator role), which your account does not have."
      />
    );
  if (state) return <StateCard kind={state} detail={state === "forbidden" ? error : undefined} onReload={() => void poll()} />;
  if (!steps) return <LoadingCard label="Waiting for signing sessions…" />;
  const open = steps.filter((s) => s.kind === "open");
  const onThisBrowser = ctx.local?.root === root;

  return (
    <div className="space-y-6">
      {error && <Outcome error={error} />}
      {open.length === 0 && (
        <Card role="status">
          <CardHeader>
            <PenLine className="size-5 text-muted-foreground" aria-hidden="true" />
            <CardTitle>
              <h2>No signature to approve</h2>
            </CardTitle>
            <CardDescription>
              When a transfer from your wallet is submitted, it appears here for you to compare with
              what you asked for. This page checks every 2 seconds.
            </CardDescription>
          </CardHeader>
        </Card>
      )}
      {open.map((step) => {
        const check = checks[step.session_id];
        const pay = transfer(step.raw);
        const failed = check && "error" in check ? check.error : null;
        const ok = check && !("error" in check) ? check : null;
        return (
          <Card key={step.session_id} data-testid="approve-open">
            <CardHeader>
              <PenLine className="size-5 text-muted-foreground" aria-hidden="true" />
              <CardTitle>
                <h2>Approve this signature</h2>
              </CardTitle>
              <CardDescription>Shown for every signing session. Compare it with what you asked for.</CardDescription>
              <CardAction>
                <Badge variant="outline">Waiting for you</Badge>
              </CardAction>
            </CardHeader>
            <CardContent className="space-y-4">
              {pay && (
                <p className="font-heading text-3xl tabular-nums">
                  {pay.amount} <span className="text-base text-muted-foreground">{pay.asset}</span>
                </p>
              )}
              {failed ? (
                <Outcome error={`The device refused this session: ${failed}`} />
              ) : ok ? (
                <Facts
                  rows={[
                    ...(pay?.to ? ([["To", <span key="to" className="font-mono text-xs break-all">{pay.to}</span>]] as [string, React.ReactNode][]) : []),
                    ...(!pay ? ([["Payload", <span key="p" className="font-mono text-xs break-all">{short(ok.payload.message_or_digest)} · {ok.payload.native_signing_context}</span>]] as [string, React.ReactNode][]) : []),
                    ["Session", <span key="s" className="font-mono text-xs break-all">{ok.session_id}</span>],
                    ["Co-signing validators", cosigners(ok.validators, user.view.threshold, user.view.committee.length)],
                    ["Nonce slot", `${ok.party.nonce_slot.network} · ${short(ok.party.nonce_slot.account)} · nonce ${ok.party.nonce_slot.nonce}`],
                    ["Operation", <span key="o" className="font-mono text-xs break-all">{ok.party.operation}</span>],
                  ]}
                />
              ) : (
                <p className="text-sm text-muted-foreground">Checking the session on this device…</p>
              )}
            </CardContent>
            <CardFooter className="flex flex-col items-start gap-3">
              <div className="flex flex-wrap gap-3">
                <Button disabled={!ok || !onThisBrowser || working !== null} onClick={() => void approve(step, ok!)}>
                  <Check aria-hidden="true" />
                  Approve with passkey
                </Button>
                <Button variant="outline" disabled={working !== null} onClick={() => void decline(step)}>
                  <X aria-hidden="true" />
                  Decline
                </Button>
              </div>
              {!onThisBrowser && <Reason>This browser does not hold the share for this wallet.</Reason>}
            </CardFooter>
          </Card>
        );
      })}
      {results.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>
              <h2>This page&apos;s sessions</h2>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Session</TableHead>
                  <TableHead>Outcome</TableHead>
                  <TableHead>Time</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {results.map((r) => (
                  <TableRow key={r.session_id}>
                    <TableCell className="font-mono text-xs">{short(r.session_id)}</TableCell>
                    <TableCell>
                      <Badge variant={r.outcome === "Signed" ? "secondary" : r.outcome === "Refused" ? "destructive" : "outline"}>
                        {r.outcome === "Signed" ? <Check aria-hidden="true" /> : <CircleSlash aria-hidden="true" />}
                        {r.outcome}
                      </Badge>
                      {r.note && <span className="ml-2 text-xs text-muted-foreground">{r.note}</span>}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">{new Date(r.at).toLocaleTimeString()}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
