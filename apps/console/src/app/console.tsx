"use client";

import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  ChevronDown,
  LockKeyhole,
  RotateCw,
  CircleAlert,
  Info,
  Menu,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { AuditNotice, NetworkBadge } from "@/components/custody-notice";
import { Card, CardContent } from "@/components/ui/card";
import { Alert, AlertTitle, AlertDescription } from "@/components/ui/alert";
import { Skeleton } from "@/components/ui/skeleton";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { SetupView } from "@/components/setup";
import { GuideView } from "@/components/guide";
import { screenFor, screens } from "@/lib/navigation";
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
    pathname === "/search"
      ? { href: "/search", label: "Search", about: "References, addresses, transactions and cases you can see." }
      : screenFor(pathname);
  const router = useRouter();
  const [menuOpen, setMenuOpen] = useState(false);
  const [data, setData] = useState<Snapshot | null>(null);
  const [session, setSession] = useState<{
    bootstrap_required: boolean;
    sso: { domain: string } | null;
    principal: Principal | null;
    needs_passkey?: boolean;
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
      setSession((s) => ({ bootstrap_required: false, sso: s?.sso ?? null, principal: null }));
      setData(null);
      // Without this, one click on ETO SSO signs the last person back in.
      if (session?.sso) window.location.assign("/cdn-cgi/access/logout");
    });
  }, [perform, session?.sso]);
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
          : "New transfer"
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
                  ? "Add funds"
                : pathname === "/setup"
                  ? "Getting started"
                  : current.label;

  // These open with their own headline, so the shared one is read only
  // by screen readers.
  const ownHeader =
    !demo &&
    (["/overview", "/funding"].includes(pathname) || pathname.startsWith("/transfers/"));

  const shownScreens = screens
    .filter((item) => item.href !== "/administration" || demo || canAdmin)
    // Every member manages their own passkeys on /team; the audit log needs admin.read.
    .filter((item) => item.href !== "/audit" || principal?.capabilities.includes("admin.read"))
    .filter((item) => !["/team", "/audit", "/tokens"].includes(item.href) || !demo);
  const groups = [...new Set(shownScreens.map((item) => item.group))].map((group) => ({
    group,
    items: shownScreens.filter((item) => item.group === group),
  }));
  // Only /wallet's CSP allows compiling the WASM device, and a client
  // navigation keeps the current document's CSP: cross that boundary with a
  // full page load.
  const screenLink = (item: (typeof screens)[number]) => {
    const page = current.href === item.href ? "page" : undefined;
    return (item.href === "/wallet") !== (current.href === "/wallet") ? (
      <a href={item.href} aria-current={page}>
        {item.label}
      </a>
    ) : (
      <Link href={item.href} aria-current={page} onClick={() => setMenuOpen(false)}>
        {item.label}
      </Link>
    );
  };
  const sending = pathname === "/transfers/new";
  const primary = [
    ["/overview", "Portfolio", current.href === "/overview"],
    ["/transfers/new", "Send", sending],
    ["/funding", "Receive", current.href === "/funding"],
    ["/transfers", "Transfers", current.href === "/transfers" && !sending],
    ["/approvals", "Approvals", current.href === "/approvals"],
  ] as const;

  // People need the guide before their first sign-in; it holds no wallet data.
  if (pathname === "/guide" && !demoMode && session && (!session.principal || session.needs_passkey))
    return (
      <main id="main" className="mx-auto max-w-6xl space-y-8 p-6 sm:p-12">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="flex items-center gap-2 text-sm font-medium">
            <span className="console-mark" aria-hidden="true" />
            The Singularity
          </p>
          <Button asChild variant="outline">
            <Link href="/setup">Sign in</Link>
          </Button>
        </div>
        <h1 className="text-[28px] leading-tight font-medium tracking-[-0.03em] sm:text-[32px]">
          How-to guide
        </h1>
        <GuideView />
      </main>
    );

  if (!demoMode && session && (!session.principal || session.needs_passkey))
    return (
      <SignIn
        key={session.principal ? "passkey" : "sign-in"}
        addPasskey={session.principal !== null}
        bootstrapRequired={session.bootstrap_required}
        sso={session.sso}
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
      <div className="console-workspace">
        <header className="console-topbar">
          <Link href="/overview" className="console-brand" aria-label="The Singularity, portfolio">
            <span className="console-mark" aria-hidden="true" />
          </Link>
          <nav aria-label="Main navigation" className="mr-auto hidden items-center gap-1 lg:flex">
            {primary.map(([href, label, active]) =>
              current.href === "/wallet" ? (
                <a key={href} href={href} className="console-nav-link">
                  {label}
                </a>
              ) : (
                <Link key={href} href={href} className="console-nav-link" aria-current={active ? "page" : undefined}>
                  {label}
                </Link>
              ),
            )}
            <DropdownMenu>
              <DropdownMenuTrigger className="console-nav-link group flex cursor-pointer items-center gap-1">
                More
                <ChevronDown
                  aria-hidden="true"
                  className="size-4 transition-transform group-data-[state=open]:rotate-180"
                />
              </DropdownMenuTrigger>
              <DropdownMenuContent sideOffset={12} className="grid w-[44rem] grid-cols-4 gap-x-4 p-6">
                {groups.map(({ group, items }) => (
                  <DropdownMenuGroup key={group} aria-label={group}>
                    <DropdownMenuLabel className="text-sm">{group}</DropdownMenuLabel>
                    {items.map((item) => (
                      <DropdownMenuItem
                        key={item.href}
                        asChild
                        className="cursor-pointer py-2 text-base font-medium aria-[current=page]:text-brand"
                      >
                        {screenLink(item)}
                      </DropdownMenuItem>
                    ))}
                  </DropdownMenuGroup>
                ))}
              </DropdownMenuContent>
            </DropdownMenu>
          </nav>
          <span className="mr-auto font-medium lg:hidden">{sending ? "Send" : current.label}</span>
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
              className="relative hidden md:block"
              onSubmit={(event) => {
                event.preventDefault();
                if (search.trim())
                  router.push(`/search?q=${encodeURIComponent(search.trim())}`);
              }}
            >
              <Search
                className="absolute top-1/2 left-3.5 size-5 -translate-y-1/2 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                aria-label="Search references, intents, transactions, vaults, destinations, cases and events"
                placeholder="Search"
                className="h-10 w-60 bg-muted pl-11"
                maxLength={160}
                value={search}
                onChange={(event) => setSearch(event.target.value)}
              />
            </form>
          )}
          <Button
            variant="ghost"
            size="icon"
            className="size-10"
            aria-label="Reload"
            title="Reload"
            onClick={() => void reload()}
            disabled={busy}
          >
            <RotateCw aria-hidden="true" />
          </Button>
          <ThemeToggle />
          {principal && (
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button className="hidden max-w-48 sm:inline-flex" aria-label={`Account: ${principal.display_name}`}>
                  <span className="truncate">{principal.display_name}</span>
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" sideOffset={12} className="w-72 p-3">
                <DropdownMenuLabel className="px-3 py-2 text-sm">
                  <span className="block text-base font-medium text-foreground">{principal.display_name}</span>
                  {principal.roles.map((r) => roleLabels[r]).join(" + ")}
                  {principal.vaults.includes("*") ? " · all vaults" : ` · ${principal.vaults.join(", ")}`}
                </DropdownMenuLabel>
                <DropdownMenuItem
                  className="cursor-pointer px-3 py-2.5 text-base"
                  onSelect={() => void signOut()}
                  disabled={busy}
                >
                  <LogOut aria-hidden="true" />
                  Sign out
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          )}
          <Sheet open={menuOpen} onOpenChange={setMenuOpen}>
            <SheetTrigger asChild>
              <Button variant="outline" size="icon" className="size-11 lg:hidden" aria-label="Open navigation">
                <Menu aria-hidden="true" />
              </Button>
            </SheetTrigger>
            <SheetContent side="right" className="overflow-y-auto bg-background px-4 pb-6">
              <SheetHeader>
                <SheetTitle>The Singularity</SheetTitle>
                <SheetDescription>
                  {principal
                    ? `${principal.display_name} · ${principal.roles.map((r) => roleLabels[r]).join(" + ")}`
                    : "Console navigation"}
                </SheetDescription>
              </SheetHeader>
              <nav aria-label="Mobile navigation" className="space-y-6 px-4">
                <Link href="/transfers/new" className="block py-1 text-2xl font-medium" onClick={() => setMenuOpen(false)}>
                  Send
                </Link>
                {groups.map(({ group, items }) => (
                  <div key={group} className="flex flex-col [&>a]:py-2.5 [&>a]:text-xl [&>a]:font-medium [&>a[aria-current]]:text-brand">
                    <p className="text-sm text-muted-foreground">{group}</p>
                    {items.map((item) => (
                      <Fragment key={item.href}>{screenLink(item)}</Fragment>
                    ))}
                  </div>
                ))}
                {principal && (
                  <Button variant="outline" className="h-12 w-full" onClick={() => void signOut()} disabled={busy}>
                    <LogOut aria-hidden="true" />
                    Sign out
                  </Button>
                )}
              </nav>
            </SheetContent>
          </Sheet>
        </header>
        <main
          id="main"
          tabIndex={-1}
          aria-busy={busy}
          className="console-main space-y-8 outline-none"
        >
          {(demo || connection?.network === "mainnet") && (
            <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
              <AuditNotice />
              <span className="text-muted-foreground">
                {demo ? "Sample data only." : "Mainnet: real funds are at risk."}
              </span>
            </p>
          )}
          {ownHeader ? (
            <h1 className="sr-only">{title}</h1>
          ) : (
            <div className="space-y-2">
              <h1 className="text-3xl font-medium sm:text-4xl">
                {title}
              </h1>
              <p className="max-w-prose text-muted-foreground">
                {/^\/vaults\/[^/]+\/policy$/.test(pathname)
                  ? "Who must approve at each amount, how much each token may move, and where it may go."
                  : pathname === "/tokens/add"
                    ? "Two Admins approve each new token, each with a passkey, before anyone can send it."
                    : pathname === "/transfers/new"
                      ? "Fill it in, check it, then create it. Nothing is signed or sent yet."
                      : pathname.startsWith("/transfers/")
                        ? "Where this transfer is, and who acts next."
                        : demo && operator
                          ? "Fixed sample records. Nothing here is live."
                          : current.about}
              </p>
            </div>
          )}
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
          {pathname === "/guide" && (
            <GuideView approverOrigin={demo ? undefined : data?.preflight.approver_origin} />
          )}
          {!data && !error && pathname !== "/guide" && (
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
                  principal={principal}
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
                      setMessage("Workspace name saved on this machine.");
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
                      : "Your role can view this inventory. Importing addresses needs a Proposer or an Admin."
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
              <footer className="flex flex-wrap justify-between gap-3 text-xs text-muted-foreground">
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
