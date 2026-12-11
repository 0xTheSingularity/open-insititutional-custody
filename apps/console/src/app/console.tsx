"use client";

import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  ShieldCheck,
  LockKeyhole,
  LayoutGrid,
  List,
  RotateCw,
  CircleAlert,
  ArrowLeftRight,
  PanelsTopLeft,
  Info,
  Wallet,
  ClipboardCheck,
  ContactRound,
  Workflow,
  Globe,
  HandCoins,
  History,
  Settings2,
  Menu,
  Users,
  ScrollText,
  Coins,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { AuditNotice, NetworkBadge } from "@/components/custody-notice";
import { Card, CardContent } from "@/components/ui/card";
import { Alert, AlertTitle, AlertDescription } from "@/components/ui/alert";
import { Skeleton } from "@/components/ui/skeleton";
import { Separator } from "@/components/ui/separator";
import { SetupView } from "@/components/setup";
import { InventoryView } from "@/components/inventory";
import { ReadinessView } from "@/components/readiness";
import { ThemeToggle } from "@/components/theme-toggle";
import { TreasuryView, CustodyUnavailable } from "@/components/treasury";
import { SampleSearchView } from "@/components/sample-search";
import type { CustodyConnection } from "@/lib/custody-model";
import { TransferListView, TransferDetailView } from "@/components/transfers";
import {
  VaultsView,
  ApprovalsView,
  DestinationsView,
  OperationsView,
  ActivityView,
} from "@/components/workbench";
import { TransferComposer } from "@/components/transfer-composer";
import { AdministrationView, AuditSection, TeamView, sectionsFor } from "@/components/administration";
import { CustodyWorkspace } from "@/components/custody-workspace";
import { SignIn } from "@/components/sign-in";
import { SuperWalletView } from "@/components/super-wallet/super-wallet-view";
import { Input } from "@/components/ui/input";
import { useRouter } from "next/navigation";
import { roleLabels } from "@/lib/roles";
import type { Principal } from "@/lib/auth";
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
  SheetDescription,
  SheetTrigger,
} from "@/components/ui/sheet";
import type { Snapshot, Preview } from "@/lib/contracts";
import { LogOut, Search } from "lucide-react";

class RequestError extends Error {
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message);
  }
}

async function api<T>(
  path: string,
  method = "GET",
  body?: unknown,
): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/console-api/v1/${path}`, {
      method,
      headers: { "Content-Type": "application/json", "X-OIC-Console": "1" },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(15000),
    });
  } catch {
    throw new RequestError(
      "The service did not acknowledge this request. Reload saved state to check the outcome before trying again.",
    );
  }
  if (!response.ok) {
    const error = (await response.json().catch(() => null)) as {
      error?: string;
    } | null;
    throw new RequestError(
      error?.error ??
        `Request not completed (${response.status}). Check the input and reload saved state.`,
      response.status,
    );
  }
  return response.json() as Promise<T>;
}

const navigation = [
  {
    href: "/overview",
    label: "Overview",
    icon: PanelsTopLeft,
  },
  { href: "/vaults", label: "Vaults", icon: Wallet },
  { href: "/tokens", label: "Tokens", icon: Coins },
  {
    href: "/transfers",
    label: "Transfers",
    icon: ArrowLeftRight,
  },
  { href: "/approvals", label: "Approvals", icon: ClipboardCheck },
  { href: "/destinations", label: "Destinations", icon: ContactRound },
  { href: "/operations", label: "Operations", icon: Workflow },
  { href: "/wallet", label: "Super wallet", icon: LockKeyhole },
  { href: "/activity", label: "Activity", icon: History },
  { href: "/team", label: "Team & access", icon: Users },
  { href: "/audit", label: "Audit log", icon: ScrollText },
  { href: "/funding", label: "Funding", icon: HandCoins },
  { href: "/setup/networks", label: "Networks", icon: Globe },
  { href: "/administration", label: "Administration", icon: Settings2 },
  {
    href: "/setup",
    label: "Getting started",
    icon: LayoutGrid,
  },
  {
    href: "/inventory",
    label: "Address inventory",
    icon: List,
  },
  {
    href: "/readiness",
    label: "Readiness",
    icon: ShieldCheck,
  },
];

/**
 * The console shell every page renders. It loads the session
 * (`GET /console-api/v1/session`) and shows {@link SignIn} until someone is
 * signed in (the hosted sample has no sign-in), then loads the setup
 * snapshot and renders the screen for the current path: the live custody
 * workspace for operator sections in local mode, the labelled sample views
 * in demo mode, or administration, setup, inventory, and readiness. Writes
 * go through one in-flight action at a time.
 */
export default function Console() {
  const pathname = usePathname();
  // Search has no navigation entry, so no nav link is marked current there.
  const current =
    (pathname === "/search"
      ? { href: "/search", label: "Search", icon: Search }
      : undefined) ??
    navigation.find(
      (item) =>
        item.href === pathname ||
        pathname.startsWith(`${item.href}/`) ||
        (item.href === "/operations" && pathname.startsWith("/cases/")),
    ) ?? navigation[0];
  const router = useRouter();
  const [menuOpen, setMenuOpen] = useState(false);
  const [data, setData] = useState<Snapshot | null>(null);
  const [session, setSession] = useState<{
    bootstrap_required: boolean;
    principal: Principal | null;
  } | null>(null);
  const [demoMode, setDemoMode] = useState(false);
  const [search, setSearch] = useState("");
  const [connection, setConnection] = useState<CustodyConnection | null>(null);
  const [custodyRefresh, setCustodyRefresh] = useState(0);
  const demo = data?.mode === "demo";
  const operator = [
    "/overview",
    "/vaults",
    "/tokens",
    "/transfers",
    "/approvals",
    "/destinations",
    "/operations",
    "/activity",
    "/search",
    "/funding",
    "/setup/networks",
  ].includes(current.href);
  const treasury = data?.sample_treasury;
  const transfer = treasury?.transfers.find(
    (item) => pathname === `/transfers/${item.id}`,
  );
  const [busy, setBusy] = useState(false);
  const [stale, setStale] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const inFlight = useRef(false);

  const perform = useCallback(
    async <T,>(action: () => Promise<T>): Promise<T | undefined> => {
      if (inFlight.current) return;
      inFlight.current = true;
      setBusy(true);
      setError("");
      setMessage("");
      try {
        return await action();
      } catch (error) {
        setError((error as Error).message);
        if (
          !(error instanceof RequestError) ||
          !error.status ||
          error.status === 409 ||
          error.status >= 500
        )
          setStale(true);
      } finally {
        inFlight.current = false;
        setBusy(false);
      }
    },
    [],
  );

  const reload = useCallback(async () => {
    await perform(async () => {
      // Local mode: establish the console session first. The public sample
      // has no sign-in and answers the session route with 403.
      let current: typeof session = null;
      try {
        current = await api<NonNullable<typeof session>>("session");
        setSession(current);
      } catch (error) {
        if (error instanceof RequestError && error.status === 403) setDemoMode(true);
        else throw error;
      }
      if (current && !current.principal) {
        setData(null);
        return;
      }
      setData(await api<Snapshot>("setup"));
      setCustodyRefresh((value) => value + 1);
      setStale(false);
    });
  }, [perform]);

  const signOut = useCallback(async () => {
    await perform(async () => {
      await api("session/logout", "POST", {});
      setSession({ bootstrap_required: false, principal: null });
      setData(null);
    });
  }, [perform]);
  const principal = session?.principal ?? null;
  const canAdmin = sectionsFor(principal).length > 0;
  const canImport =
    demo || Boolean(principal?.capabilities.includes("migration.manage"));

  useEffect(() => {
    void reload();
    const focus = () => {
      void reload();
    };
    window.addEventListener("focus", focus);
    return () => window.removeEventListener("focus", focus);
  }, [reload]);

  const title =
    pathname === "/overview"
      ? "Treasury overview"
      : pathname === "/transfers/new"
        ? demo
          ? "Explore transfer review"
          : "New local transfer"
        : pathname.startsWith("/transfers/")
          ? "Transfer details"
          : pathname.startsWith("/cases/")
            ? "Operational case"
            : pathname === "/search"
              ? "Search"
            : pathname === "/tokens/add"
              ? "Add a token"
            : /^\/vaults\/[^/]+\/policy$/.test(pathname)
              ? "Vault policy"
            : pathname.startsWith("/vaults/")
              ? "Vault details"
              : pathname === "/readiness"
                ? "Production readiness"
                : pathname === "/funding"
                  ? "Fund test wallets"
                : pathname === "/setup"
                  ? "Workspace setup"
                  : current.label;

  const links = navigation
    .filter((item) => item.href !== "/administration" || demo || canAdmin)
    // Every member manages their own passkeys on /team; the audit log needs admin.read.
    .filter((item) => item.href !== "/audit" || principal?.capabilities.includes("admin.read"))
    .filter((item) => !["/team", "/audit", "/tokens"].includes(item.href) || !demo)
    .map((item, index, shown) => (
    <Fragment key={item.href}>
      {(index === 0 || shown[index - 1]?.href === "/activity") && (
        <p className="console-nav-heading">
          {index === 0 ? "Operations" : "Workspace"}
        </p>
      )}
      <Button asChild variant="ghost" className="console-nav-link">
        {/* Only /wallet's CSP allows compiling the WASM device, and a client
            navigation keeps the current document's CSP: cross that boundary
            with a full page load. */}
        {(item.href === "/wallet") !== (current.href === "/wallet") ? (
          <a href={item.href} aria-current={current.href === item.href ? "page" : undefined}>
            <item.icon className="size-4" aria-hidden="true" />
            {item.label}
          </a>
        ) : (
          <Link
            href={item.href}
            onClick={() => setMenuOpen(false)}
            aria-current={current.href === item.href ? "page" : undefined}
          >
            <item.icon className="size-4" aria-hidden="true" />
            {item.label}
          </Link>
        )}
      </Button>
    </Fragment>
  ));

  if (!demoMode && session && !session.principal)
    return (
      <SignIn
        bootstrapRequired={session.bootstrap_required}
        onSignedIn={() => void reload()}
      />
    );

  return (
    <>
      <a
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-md focus:bg-card focus:p-3"
        href="#main"
      >
        Skip to content
      </a>
      <aside className="console-rail">
        <Link
          href="/setup"
          className="console-brand"
          aria-label="The Singularity custody console"
        >
          <span className="console-mark" aria-hidden="true" />
          The Singularity
        </Link>
        <nav aria-label="Main navigation" className="space-y-1">
          {links}
        </nav>
        <div className="mt-auto hidden pt-16 lg:block">
          <Separator />
          <div className="space-y-4 px-3 py-5 text-xs text-muted-foreground">
            <div>
              <span>Test workspace</span>
              <p className="mt-1 break-words text-sm font-medium text-foreground">
                {data?.setup.workspace_name ?? "Local workspace"}
              </p>
            </div>
            <p className="flex items-center gap-2 text-foreground">
              <LockKeyhole className="size-3.5" aria-hidden="true" />
              No signing authority
            </p>
          </div>
        </div>
      </aside>
      <div className="console-workspace">
        <header className="console-topbar text-xs">
          <Sheet open={menuOpen} onOpenChange={setMenuOpen}>
            <SheetTrigger asChild>
              <Button
                variant="outline"
                size="icon"
                className="size-11 lg:hidden"
                aria-label="Open navigation"
              >
                <Menu aria-hidden="true" />
              </Button>
            </SheetTrigger>
            <SheetContent
              side="left"
              className="overflow-y-auto bg-card px-3 pb-6"
            >
              <SheetHeader>
                <SheetTitle>The Singularity</SheetTitle>
                <SheetDescription>
                  Test workspace · no signing authority
                </SheetDescription>
              </SheetHeader>
              <nav aria-label="Mobile navigation" className="space-y-1">
                {links}
              </nav>
            </SheetContent>
          </Sheet>
          <span className="mr-auto min-w-0 truncate text-muted-foreground">
            <span className="hidden sm:inline">
              Custody <span className="px-2">/</span>
            </span>
            <span className="text-foreground">{current.label}</span>
          </span>
          {(demo || connection) && (
            <NetworkBadge
              className="hidden sm:inline-flex"
              network={demo ? "sample" : connection!.network}
              detail={demo ? undefined : connection!.names.join(" · ")}
            />
          )}
          {!demo && principal && (
            <form
              role="search"
              className="hidden items-center gap-2 md:flex"
              onSubmit={(event) => {
                event.preventDefault();
                if (search.trim())
                  router.push(`/search?q=${encodeURIComponent(search.trim())}`);
              }}
            >
              <Search className="size-4 text-muted-foreground" aria-hidden="true" />
              <Input
                aria-label="Search references, intents, transactions, vaults, destinations, cases and events"
                placeholder="Search everything you can see"
                className="h-9 w-64"
                maxLength={160}
                value={search}
                onChange={(event) => setSearch(event.target.value)}
              />
            </form>
          )}
          {principal && (
            <span className="hidden max-w-72 flex-col text-right leading-tight lg:flex">
              <span className="truncate text-foreground">{principal.display_name}</span>
              <span className="truncate text-muted-foreground">
                {principal.roles.map((r) => roleLabels[r]).join(" + ")}
                {principal.vaults.includes("*") ? " · all vaults" : ` · ${principal.vaults.join(", ")}`}
              </span>
            </span>
          )}
          <ThemeToggle />
          {principal && (
            <Button
              variant="outline"
              size="sm"
              className="h-9 gap-2"
              onClick={() => void signOut()}
              disabled={busy}
            >
              <LogOut aria-hidden="true" />
              Sign out
            </Button>
          )}
        </header>
        <main
          id="main"
          tabIndex={-1}
          aria-busy={busy}
          className="console-main space-y-8 outline-none"
        >
          <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
            <AuditNotice />
            <span className="text-muted-foreground">
              {demo
                ? "Sample data only."
                : connection?.network === "mainnet"
                  ? "Mainnet: real funds are at risk."
                  : "Test networks and simulators only."}
            </span>
          </p>
          <div className="flex flex-wrap items-start justify-between gap-5">
            <div className="max-w-2xl">
              <h1 className="font-heading text-[32px] leading-tight font-normal tracking-[-0.02em] sm:text-4xl">
                {title}
              </h1>
              <p className="mt-2 text-sm leading-relaxed text-muted-foreground">
                {/^\/vaults\/[^/]+\/policy$/.test(pathname)
                  ? "Who must approve at each amount, how much each token may move, and where it may go."
                  : pathname === "/tokens/add"
                    ? "Two admins approve each new token, each with a passkey, before anyone can send it."
                  : [
                  "/overview",
                  "/vaults",
                  "/transfers",
                  "/approvals",
                  "/destinations",
                  "/operations",
                  "/activity",
                  "/search",
                ].includes(current.href)
                  ? demo
                    ? "Fixed sample records. Nothing here is live."
                    : "Vaults, transfers and evidence from your local custody stack."
                  : pathname === "/funding"
                    ? "Send test funds to your vault. Balances update on their own."
                    : pathname === "/setup/networks"
                      ? "The networks this install reads, and the mainnet lock."
                  : pathname === "/inventory"
                    ? demo
                      ? "Sample public addresses."
                      : "Public addresses you watch. Your current custodian keeps control."
                    : pathname === "/readiness"
                      ? "What must be verified before real funds."
                      : current.href === "/tokens"
                        ? "Balances are read from chain when this page opens. A new token needs two admins before anyone can send it."
                      : current.href === "/team"
                        ? "Who can sign in, what each role may do, and which vaults each person reaches."
                        : current.href === "/audit"
                          ? "Append-only record of every member, role, policy, proposal, approval and signing request in this console."
                      : demo
                        ? "Sample setup and administration."
                        : "Name the workspace, import addresses, send a test transfer."}
              </p>
            </div>
            <Button
              variant="outline"
              className="h-11 gap-2 sm:mt-1 sm:h-9"
              onClick={() => void reload()}
              disabled={busy}
            >
              <RotateCw aria-hidden="true" />
              Reload
            </Button>
          </div>
          {demo && (
            <Alert className="sample-notice">
              <Info aria-hidden="true" />
              <AlertTitle>Public sample. No real custody.</AlertTitle>
              <AlertDescription>
                No saving, approvals, signing or fund movement. CSV previews are
                temporary: use public test addresses only, never keys,
                credentials or private data.
              </AlertDescription>
            </Alert>
          )}
          {error && (
            <Alert variant="destructive">
              <CircleAlert aria-hidden="true" />
              <AlertTitle>Request not completed</AlertTitle>
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          {/* One live region that stays mounted, so announcements are read;
              it takes no space until there is a message to show. */}
          <div role="status" aria-live="polite" className={message ? undefined : "sr-only"}>
            <Alert
              className={
                message ? "border-success-border bg-success-surface text-success" : undefined
              }
            >
              <AlertDescription className="text-inherit">
                {message || (busy ? "Request in progress." : "")}
              </AlertDescription>
            </Alert>
          </div>
          {stale && data && (
            <Alert className="border-warning-border bg-warning-surface">
              <LockKeyhole aria-hidden="true" />
              <AlertTitle>Last-known state; actions are paused.</AlertTitle>
              <AlertDescription>
                Reload to
                establish the latest outcome. Unsaved CSV content is not stored.
              </AlertDescription>
            </Alert>
          )}
          {!data && !error && (
            <Card role="status">
              <CardContent className="space-y-4">
                <span className="text-sm text-muted-foreground">
                  Connecting to the console service…
                </span>
                <Skeleton className="h-6 w-2/3" />
                <Skeleton className="h-28 w-full" />
              </CardContent>
            </Card>
          )}
          {data && (
            <>
              {!demo && operator && (
                <CustodyWorkspace
                  approverOrigin={data.preflight.approver_origin}
                  principal={principal}
                  pathname={pathname}
                  refreshKey={custodyRefresh}
                  onConnection={setConnection}
                />
              )}
              {demo && (
                <>
                  {pathname === "/overview" &&
                    (treasury ? (
                      <TreasuryView treasury={treasury} />
                    ) : (
                      <CustodyUnavailable />
                    ))}
                  {pathname === "/transfers" &&
                    (treasury ? (
                      <TransferListView treasury={treasury} />
                    ) : (
                      <CustodyUnavailable />
                    ))}
                  {transfer && treasury && (
                    <TransferDetailView
                      transfer={transfer}
                      treasury={treasury}
                    />
                  )}
                  {pathname === "/transfers/new" &&
                    (treasury ? (
                      <TransferComposer treasury={treasury} />
                    ) : (
                      <CustodyUnavailable />
                    ))}
                  {current.href === "/vaults" &&
                    (treasury ? (
                      <VaultsView
                        treasury={treasury}
                        id={pathname.split("/")[2]}
                      />
                    ) : (
                      <CustodyUnavailable />
                    ))}
                  {pathname === "/approvals" &&
                    (treasury ? (
                      <ApprovalsView treasury={treasury} />
                    ) : (
                      <CustodyUnavailable />
                    ))}
                  {pathname === "/destinations" &&
                    (treasury ? (
                      <DestinationsView treasury={treasury} />
                    ) : (
                      <CustodyUnavailable />
                    ))}
                  {current.href === "/operations" &&
                    (treasury ? (
                      <OperationsView
                        treasury={treasury}
                        caseId={
                          pathname.startsWith("/cases/")
                            ? pathname.split("/")[2]
                            : undefined
                        }
                      />
                    ) : (
                      <CustodyUnavailable />
                    ))}
                  {pathname === "/activity" &&
                    (treasury ? (
                      <ActivityView treasury={treasury} />
                    ) : (
                      <CustodyUnavailable />
                    ))}
                  {pathname === "/search" &&
                    (treasury ? (
                      <SampleSearchView treasury={treasury} />
                    ) : (
                      <CustodyUnavailable />
                    ))}
                </>
              )}
              {current.href === "/team" && principal && !demo && (
                <TeamView principal={principal} pending={pathname === "/team/pending"} />
              )}
              {current.href === "/audit" && principal && !demo && (
                <AuditSection />
              )}
              {current.href === "/administration" && (
                <AdministrationView
                  principal={principal}
                  snapshot={data}
                  section={pathname.split("/")[2]}
                />
              )}
              {pathname === "/setup" && (
                <SetupView
                  snapshot={data}
                  disabled={
                    busy ||
                    stale ||
                    demo ||
                    !principal?.capabilities.includes("config.request")
                  }
                  onCreate={(name) =>
                    perform(async () => {
                      const saved = await api<Snapshot>("workspace", "PUT", {
                        name,
                        base_revision: data.setup.revision,
                      });
                      setData(saved);
                      setMessage("Test workspace saved on this machine.");
                      return saved;
                    })
                  }
                />
              )}
              {pathname === "/inventory" && (
                <InventoryView
                  snapshot={data}
                  disabled={busy || stale || !canImport}
                  readOnlyReason={
                    canImport
                      ? undefined
                      : "Your role can view this inventory. Importing addresses needs a treasury operator or security administrator."
                  }
                  onPreview={(csv) =>
                    perform(() =>
                      api<Preview>("inventory/preview", "POST", { csv }),
                    )
                  }
                  onSave={(csv) =>
                    perform(async () => {
                      const saved = await api<Snapshot>("inventory", "PUT", {
                        csv,
                        base_revision: data.setup.revision,
                      });
                      setData(saved);
                      setMessage(
                        "Watch-only addresses saved. No funds or signing authority moved.",
                      );
                      return saved;
                    })
                  }
                />
              )}
              {pathname === "/readiness" && <ReadinessView snapshot={data} />}
              {current.href === "/wallet" && <SuperWalletView principal={principal} pathname={pathname} demo={demo} />}
              <Separator />
              <footer className="flex flex-wrap justify-between gap-3 text-xs text-muted-foreground">
                <span className="flex flex-wrap items-center gap-x-4 gap-y-2">
                  <span>No private keys or approval authority in this console.</span>
                </span>
                <span>
                  {demo
                    ? "Read-only sample · no user data is saved"
                    : data.setup.updated_at
                      ? `Saved ${new Date(data.setup.updated_at * 1000).toLocaleString()} · revision ${data.setup.revision}`
                      : "No workspace saved yet"}
                </span>
              </footer>
            </>
          )}
        </main>
      </div>
    </>
  );
}
