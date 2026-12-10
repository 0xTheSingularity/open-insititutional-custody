"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { Coins, Plus, Search, Send, TriangleAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  Table,
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Amount } from "@/components/amount";
import { custodyRequest } from "@/lib/custody-client";
import {
  assetIdentity,
  base58,
  readChainBalances,
  readTokenLookup,
  readWalletBalances,
  signerReady,
  type AssetEntry,
  type Holdings,
  type LocalCatalog,
  type LocalStatus,
  type TokenLookup,
} from "@/lib/custody-model";
import { can, type Principal } from "@/lib/console-client";

/**
 * The Tokens screens: `/tokens` lists every enrolled asset per vault wallet
 * with its balance read from chain now, and `/tokens/add` lets an admin
 * look a token up by mint or contract address and propose enrolling it.
 *
 * How to use: render `<TokensView add={pathname === "/tokens/add"} … />`
 * inside the custody workspace with the catalog, the reconciled status and
 * the `GET assets` entries. The add form needs `config.request` and access
 * to every vault; others see the list only, and the console API refuses
 * them too. A proposal waits for two admins at Team & access → Pending
 * changes before the custody stack enrolls it.
 *
 * Verify: open `/tokens` and `/tokens/add` as an admin and as a proposer;
 * only the admin sees "Add token", and a lookup shows decimals and symbol
 * read from chain.
 */
export function TokensView({
  add,
  catalog,
  status,
  entries,
  principal,
  disabled,
  onProposed,
}: {
  add: boolean;
  catalog: LocalCatalog;
  status: LocalStatus;
  entries: AssetEntry[];
  principal: Principal | null;
  disabled: boolean;
  onProposed: () => void;
}) {
  const mayAdd =
    can(principal, "config.request") && Boolean(principal?.vaults.includes("*"));
  if (add)
    return mayAdd ? (
      <AddToken catalog={catalog} disabled={disabled} onProposed={onProposed} />
    ) : (
      <Alert>
        <TriangleAlert aria-hidden="true" />
        <AlertTitle>Adding a token needs an admin with every vault</AlertTitle>
        <AlertDescription>
          Ask an admin to propose it. Each token needs two admins to approve it.
        </AlertDescription>
      </Alert>
    );
  return (
    <TokenList
      catalog={catalog}
      status={status}
      entries={entries}
      mayAdd={mayAdd}
      mayPropose={can(principal, "transfer.propose")}
      vaults={principal?.vaults ?? []}
    />
  );
}

function networkName(catalog: LocalCatalog, networkId: string) {
  return (
    catalog.profiles.find((p) => p.network_id === networkId)?.display_name ??
    networkId
  );
}

function TokenList({
  catalog,
  status,
  entries,
  mayAdd,
  mayPropose,
  vaults,
}: {
  catalog: LocalCatalog;
  status: LocalStatus;
  entries: AssetEntry[];
  mayAdd: boolean;
  mayPropose: boolean;
  /** The member's vault scope; `*` is every vault. */
  vaults: string[];
}) {
  // A pending token whose console approval expired or was rejected stays
  // proposed upstream, which refuses proposing it again; this opens a new
  // console quorum for the same custody proposal (an open one is reused).
  const [reopenNote, setReopenNote] = useState("");
  const [reopening, setReopening] = useState(false);
  async function reopen(entry: AssetEntry) {
    setReopening(true);
    setReopenNote("");
    try {
      await custodyRequest(
        `configuration-proposals/${encodeURIComponent(entry.proposal_id!)}/reopen`,
        { method: "POST" },
      );
      setReopenNote(
        `${entry.asset.symbol} is waiting for a second admin at Team & access → Pending changes.`,
      );
    } catch (e) {
      setReopenNote(e instanceof Error ? e.message : "The proposal could not be opened again.");
    } finally {
      setReopening(false);
    }
  }
  // Only wallets in the member's vaults; the custody bridge refuses the rest.
  const wallets = catalog.wallets.filter(
    (w) => w.active && (vaults.includes("*") || vaults.includes(w.vault_id)),
  );
  // Balances read from chain now, per wallet; a wallet whose read failed
  // shows its reason instead of a number. Tagged so an asset ID can never
  // collide with the error field.
  const [chain, setChain] = useState<
    Record<string, { balances: Map<string, string> } | { error: string }>
  >({});
  // Reconciled holdings per wallet, tokens included; `status` lists only
  // the native coins, so it is the fallback until this read returns.
  const [journal, setJournal] = useState<Record<string, Holdings[]>>({});
  useEffect(() => {
    let live = true;
    setChain({});
    setJournal({});
    for (const w of wallets)
      custodyRequest(`wallets/${encodeURIComponent(w.chain_wallet_id)}/balances`)
        .then((value) => {
          const { balances } = readWalletBalances(value);
          if (live) setJournal((j) => ({ ...j, [w.chain_wallet_id]: balances }));
        })
        .catch(() => {});
    for (const w of wallets)
      custodyRequest(
        `wallets/${encodeURIComponent(w.chain_wallet_id)}/chain-balances`,
      )
        .then((value) => {
          const read = readChainBalances(value);
          const balances = new Map(
            read.balances.map((b) => [b.asset_id, b.amount_base_units]),
          );
          if (live)
            setChain((c) => ({ ...c, [w.chain_wallet_id]: { balances } }));
        })
        .catch((e: Error) => {
          if (live)
            setChain((c) => ({
              ...c,
              [w.chain_wallet_id]: { error: e.message },
            }));
        });
    return () => {
      live = false;
    };
    // Re-read when the wallet set, the registry or status changes.
  }, [catalog, entries, status, vaults.join(",")]);
  const vaultName = (id: string) =>
    catalog.vaults.find((v) => v.vault_id === id)?.display_name ?? id;
  const rows = wallets.flatMap((w) =>
    entries
      .filter((e) => e.asset.network_id === w.network_id)
      .map((e) => ({ wallet: w, entry: e })),
  );
  const pending = entries.filter((e) => e.state === "pending");
  const needRestart = entries.filter(
    (e) => e.state === "active" && !signerReady(catalog, e.asset.asset_id),
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="font-heading text-2xl">Enrolled tokens</h2>
          <p className="mt-1 text-sm text-muted-foreground">
            Native coins, ERC-20 and SPL tokens per vault wallet. Networks are
            never summed.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          {mayAdd && (
            <Button asChild variant="outline">
              <Link href="/tokens/add">
                <Plus aria-hidden="true" />
                Add token
              </Link>
            </Button>
          )}
          {mayPropose && (
            <Button asChild>
              <Link href="/transfers/new">
                <Send aria-hidden="true" />
                Send
              </Link>
            </Button>
          )}
        </div>
      </div>
      {needRestart.length > 0 && (
        <Alert>
          <TriangleAlert aria-hidden="true" />
          <AlertTitle>
            Restart the custody stack before sending{" "}
            {needRestart.map((e) => e.asset.symbol).join(", ")}
          </AlertTitle>
          <AlertDescription>
            The stack&apos;s signers load the token list when they start, so a
            token enrolled since then cannot be signed yet. Run{" "}
            <code>bash scripts/local-stack/restart.sh &quot;$INSTALL&quot;</code>{" "}
            and reload this page.
          </AlertDescription>
        </Alert>
      )}
      {pending.length > 0 && (
        <Alert>
          <Coins aria-hidden="true" />
          <AlertTitle>
            {pending.length === 1
              ? "1 token is waiting for admin approval"
              : `${pending.length} tokens are waiting for admin approval`}
          </AlertTitle>
          <AlertDescription>
            {pending.map((e) => e.asset.symbol).join(", ")} can be sent once two
            admins approve.{" "}
            <Link className="underline underline-offset-4" href="/team/pending">
              Review pending changes
            </Link>
            {mayAdd && (
              <span className="mt-2 flex flex-wrap items-center gap-2">
                <span className="text-xs">
                  Not on Pending changes because its approval expired or was rejected?
                </span>
                {pending
                  .filter((e) => e.proposal_id)
                  .map((e) => (
                    <Button
                      key={e.asset.asset_id}
                      variant="outline"
                      size="sm"
                      disabled={reopening}
                      onClick={() => void reopen(e)}
                    >
                      Ask admins again for {e.asset.symbol}
                    </Button>
                  ))}
              </span>
            )}
            {reopenNote && (
              <span role="status" className="mt-2 block">
                {reopenNote}
              </span>
            )}
          </AlertDescription>
        </Alert>
      )}
      <Card>
        <CardContent>
          <Table>
            <TableCaption>
              Only enrolled tokens are listed. Tokens someone sends unasked are
              not shown, sent or priced.
            </TableCaption>
            <TableHeader>
              <TableRow>
                <TableHead>Token</TableHead>
                <TableHead>Vault</TableHead>
                <TableHead>Network</TableHead>
                <TableHead className="text-right">On chain now</TableHead>
                <TableHead className="text-right">Available</TableHead>
                <TableHead>
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map(({ wallet, entry }) => {
                const a = entry.asset;
                const id = assetIdentity(a.asset);
                const read = chain[wallet.chain_wallet_id];
                const onChain =
                  read && "balances" in read
                    ? read.balances.get(a.asset_id)
                    : undefined;
                const held = (
                  journal[wallet.chain_wallet_id] ??
                  status.balances.map((b) => b.holdings)
                ).find(
                  (h) =>
                    h.chain_wallet_id === wallet.chain_wallet_id &&
                    h.asset_id === a.asset_id,
                )?.available;
                // The stack's signers load the token list at start: a token
                // enrolled since needs a restart before it can be sent.
                const restart =
                  entry.state === "active" && !signerReady(catalog, a.asset_id);
                const sendable =
                  entry.state === "active" && a.behavior === "standard" && !restart;
                return (
                  <TableRow key={`${wallet.chain_wallet_id}:${a.asset_id}`}>
                    <TableCell>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium">{a.symbol}</span>
                        <Badge variant="secondary">{id.standard}</Badge>
                        {entry.state === "pending" && (
                          <Badge variant="outline">Waiting for admins</Badge>
                        )}
                        {a.behavior === "nonstandard" && (
                          <Badge variant="outline">Watch only</Badge>
                        )}
                        {restart && (
                          <Badge
                            variant="outline"
                            title="The custody stack's signers load the token list when they start. Run bash scripts/local-stack/restart.sh with your install directory, then send."
                          >
                            Restart stack to send
                          </Badge>
                        )}
                      </div>
                      {id.address && (
                        <code
                          className="mt-1 block max-w-64 truncate text-xs text-muted-foreground"
                          title={id.address}
                        >
                          {id.address}
                        </code>
                      )}
                    </TableCell>
                    <TableCell>{vaultName(wallet.vault_id)}</TableCell>
                    <TableCell>
                      <Badge variant="outline">
                        {networkName(catalog, wallet.network_id)}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-right">
                      {onChain !== undefined ? (
                        <Amount units={onChain} asset={a} />
                      ) : read && "error" in read ? (
                        <span
                          className="text-xs text-muted-foreground"
                          title={read.error}
                        >
                          Not read
                        </span>
                      ) : entry.state === "pending" ? (
                        <span className="text-xs text-muted-foreground">—</span>
                      ) : (
                        <span className="text-xs text-muted-foreground">
                          Reading…
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="text-right">
                      {held !== undefined ? (
                        <Amount units={held} asset={a} />
                      ) : (
                        <span
                          className="text-xs text-muted-foreground"
                          title="No reconciled holding yet; the reconciler reports it after the next observed block."
                        >
                          —
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="text-right">
                      {mayPropose && sendable && (
                        <Button asChild variant="ghost" size="sm">
                          <Link
                            href={`/transfers/new?wallet=${encodeURIComponent(wallet.chain_wallet_id)}&asset=${encodeURIComponent(a.asset_id)}`}
                            aria-label={`Send ${a.symbol} from ${vaultName(wallet.vault_id)}`}
                          >
                            Send
                          </Link>
                        </Button>
                      )}
                    </TableCell>
                  </TableRow>
                );
              })}
              {rows.length === 0 && (
                <TableRow>
                  <TableCell colSpan={6} className="text-muted-foreground">
                    No active vault wallet holds an enrolled asset yet.
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}

function AddToken({
  catalog,
  disabled,
  onProposed,
}: {
  catalog: LocalCatalog;
  disabled: boolean;
  onProposed: () => void;
}) {
  const networks = catalog.profiles.filter(
    (p, i, all) => all.findIndex((q) => q.network_id === p.network_id) === i,
  );
  const [network, setNetwork] = useState(networks[0]?.network_id ?? "");
  const [address, setAddress] = useState("");
  // The chain facts and the exact network and address they were read for;
  // proposing sends that address, never a later edit.
  const [found, setFound] = useState<(TokenLookup & { network: string; address: string }) | null>(null);
  const request = useRef(0);
  const [assetId, setAssetId] = useState("");
  const [symbol, setSymbol] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [proposed, setProposed] = useState<string | null>(null);
  const solana =
    catalog.profiles.find((p) => p.network_id === network)?.adapter_id ===
    "solana";
  const identity = found && assetIdentity(found.facts.asset);
  const sendable = found?.facts.behavior === "standard" && !found.enrolled_as;

  async function lookup() {
    const asked = { network, address: address.trim() };
    const id = ++request.current;
    setBusy(true);
    setError("");
    setFound(null);
    setProposed(null);
    try {
      const read = readTokenLookup(
        await custodyRequest("assets/lookup", {
          method: "POST",
          body: { network_id: asked.network, address: asked.address },
        }),
      );
      // A newer lookup, or an edit, superseded this one.
      if (id !== request.current) return;
      setFound({ ...read, ...asked });
      setSymbol("");
      const suggested = (read.facts.symbol ?? "")
        .toLowerCase()
        .replace(/[^a-z0-9._-]/g, "");
      setAssetId(
        suggested
          ? `${suggested}-${network.split("-").pop()}`.slice(0, 64)
          : "",
      );
    } catch (e) {
      if (id === request.current) setError((e as Error).message);
    } finally {
      if (id === request.current) setBusy(false);
    }
  }

  async function propose() {
    if (!found) return;
    setBusy(true);
    setError("");
    try {
      const reply = (await custodyRequest("assets/proposals", {
        method: "POST",
        body: {
          network_id: found.network,
          address: found.address,
          asset_id: assetId.trim(),
          ...(found.facts.symbol ? {} : { symbol: symbol.trim() }),
        },
      })) as { proposal?: { proposal_id?: unknown } };
      setProposed(String(reply.proposal?.proposal_id ?? ""));
      onProposed();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid max-w-2xl gap-6">
      <div>
        <h2 className="font-heading text-2xl">Token address</h2>
        <p className="mt-1 text-sm text-muted-foreground">
          Paste the contract (EVM) or mint (Solana). The custody service reads
          symbol and decimals from the chain before anything is proposed.
        </p>
      </div>
      {error && (
        <Alert variant="destructive" role="alert">
          <AlertTitle>Not completed</AlertTitle>
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {proposed !== null ? (
        <Alert role="status">
          <Coins aria-hidden="true" />
          <AlertTitle>Token proposed; 1 of 2 admin approvals recorded</AlertTitle>
          <AlertDescription>
            <span>
              Another admin approves it with a passkey at{" "}
              <Link className="underline underline-offset-4" href="/team/pending">
                Team & access → Pending changes
              </Link>
              . Proposal <code className="text-xs">{proposed}</code>.
            </span>
          </AlertDescription>
        </Alert>
      ) : (
        <Card>
          <CardContent>
            <form
              className="grid gap-5"
              onSubmit={(event) => {
                event.preventDefault();
                void lookup();
              }}
            >
              <div className="grid gap-5 sm:grid-cols-[minmax(0,14rem)_minmax(0,1fr)]">
                <div className="space-y-2">
                  <Label htmlFor="token-network">Network</Label>
                  <Select
                    value={network}
                    disabled={disabled || busy}
                    onValueChange={(v) => {
                      request.current++;
                      setNetwork(v);
                      setFound(null);
                    }}
                  >
                    <SelectTrigger id="token-network" className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {networks.map((p) => (
                        <SelectItem key={p.network_id} value={p.network_id}>
                          {p.display_name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="token-address">
                    {solana ? "Mint address" : "Contract address"}
                  </Label>
                  <Input
                    id="token-address"
                    className="h-11 font-mono text-sm"
                    value={address}
                    readOnly={busy}
                    onChange={(e) => {
                      request.current++;
                      setAddress(e.target.value);
                      setFound(null);
                    }}
                    maxLength={128}
                    required
                    autoComplete="off"
                    spellCheck={false}
                    placeholder={solana ? "Base58 mint" : "0x…"}
                  />
                </div>
              </div>
              <div>
                <Button
                  type="submit"
                  variant="outline"
                  disabled={disabled || busy || !address.trim()}
                >
                  <Search aria-hidden="true" />
                  {busy && !found ? "Reading the chain…" : "Look up on chain"}
                </Button>
              </div>
            </form>
          </CardContent>
        </Card>
      )}
      {found && identity && proposed === null && (
        <Card>
          <CardHeader>
            <CardTitle>
              <h3>Read from {networkName(catalog, found.facts.network_id)}</h3>
            </CardTitle>
            <CardDescription>
              Values from the chain, not from the address you typed.
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-5">
            <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-6 gap-y-2 text-sm">
              <dt className="text-muted-foreground">Symbol</dt>
              <dd className="text-right">{found.facts.symbol ?? "Not set on chain"}</dd>
              <dt className="text-muted-foreground">Decimals</dt>
              <dd className="text-right">{found.facts.decimals}</dd>
              <dt className="text-muted-foreground">Standard</dt>
              <dd className="text-right">{identity.standard}</dd>
              {identity.address && (
                <>
                  <dt className="text-muted-foreground">
                    {solana ? "Mint" : "Contract"}
                  </dt>
                  <dd className="text-right font-mono text-xs break-all">
                    {identity.address}
                  </dd>
                </>
              )}
              {"spl_token" in (found.facts.asset as object) && (
                <>
                  <dt className="text-muted-foreground">Token program</dt>
                  <dd className="text-right font-mono text-xs break-all">
                    {base58(
                      (found.facts.asset as { spl_token: { token_program: string } })
                        .spl_token.token_program,
                    )}
                  </dd>
                </>
              )}
            </dl>
            {found.facts.behavior === "nonstandard" && (
              <Alert variant="destructive">
                <TriangleAlert aria-hidden="true" />
                <AlertTitle>Watch only; this token cannot be sent</AlertTitle>
                <AlertDescription>
                  {found.facts.note ??
                    "It has transfer hooks, fees or delegates the transfer review cannot account for."}
                </AlertDescription>
              </Alert>
            )}
            {found.enrolled_as && (
              <Alert>
                <AlertTitle>Already enrolled as {found.enrolled_as}</AlertTitle>
                <AlertDescription>
                  <Link className="underline underline-offset-4" href="/tokens">
                    Back to tokens
                  </Link>
                </AlertDescription>
              </Alert>
            )}
            <Alert className="border-warning-border bg-warning-surface">
              <TriangleAlert aria-hidden="true" />
              <AlertTitle>Check the address, not the name</AlertTitle>
              <AlertDescription>
                Anyone can create a token called MEME or USDC. Compare the{" "}
                {solana ? "mint" : "contract"} with the issuer&apos;s published
                address.
              </AlertDescription>
            </Alert>
            {sendable && (
              <form
                className="grid gap-5"
                onSubmit={(event) => {
                  event.preventDefault();
                  void propose();
                }}
              >
                <div className="grid gap-5 sm:grid-cols-2">
                  <div className="space-y-2">
                    <Label htmlFor="token-id">Token id</Label>
                    <Input
                      id="token-id"
                      className="h-11 font-mono text-sm"
                      value={assetId}
                      onChange={(e) => setAssetId(e.target.value)}
                      pattern="[a-z0-9][a-z0-9._\-]{0,63}"
                      maxLength={64}
                      required
                    />
                    <p className="text-xs text-muted-foreground">
                      Policies and limits name the token by this id.
                    </p>
                  </div>
                  {!found.facts.symbol && (
                    <div className="space-y-2">
                      <Label htmlFor="token-symbol">Symbol</Label>
                      <Input
                        id="token-symbol"
                        className="h-11"
                        value={symbol}
                        onChange={(e) => setSymbol(e.target.value)}
                        maxLength={32}
                        required
                      />
                      <p className="text-xs text-muted-foreground">
                        The chain has none; type the one people use.
                      </p>
                    </div>
                  )}
                </div>
                <div className="flex flex-wrap gap-3">
                  <Button asChild variant="outline">
                    <Link href="/tokens">Cancel</Link>
                  </Button>
                  <Button type="submit" disabled={disabled || busy}>
                    Propose token (needs 2 admins)
                  </Button>
                </div>
              </form>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  );
}
