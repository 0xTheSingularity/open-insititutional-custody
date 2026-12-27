import {
  ArrowLeftRight,
  BookOpen,
  ClipboardCheck,
  Coins,
  ContactRound,
  Globe,
  HandCoins,
  History,
  LayoutGrid,
  List,
  LockKeyhole,
  PanelsTopLeft,
  ScrollText,
  Settings2,
  ShieldCheck,
  Users,
  Wallet,
  Workflow,
  type LucideIcon,
} from "lucide-react";

/** One console screen: its sidebar entry, and the one line that says what it
 * is for. That line is the screen's subtitle and its row in the guide. */
export type Screen = {
  href: string;
  label: string;
  icon: LucideIcon;
  group: "Start here" | "Move money" | "Check and audit" | "Set up";
  about: string;
};

/** Every screen, in sidebar order. Groups are contiguous. */
export const screens: Screen[] = [
  { href: "/setup", label: "Getting started", icon: LayoutGrid, group: "Start here", about: "What is done, and the one thing to do next." },
  { href: "/guide", label: "How-to guide", icon: BookOpen, group: "Start here", about: "What this wallet is, who does what, and how to do each job." },
  { href: "/overview", label: "Portfolio", icon: PanelsTopLeft, group: "Move money", about: "Balances, and transfers that still need someone." },
  { href: "/transfers", label: "Transfers", icon: ArrowLeftRight, group: "Move money", about: "Start a transfer, or follow one until the network finalizes it." },
  { href: "/approvals", label: "Approvals", icon: ClipboardCheck, group: "Move money", about: "Transfers waiting for an Approver." },
  { href: "/funding", label: "Receive", icon: HandCoins, group: "Move money", about: "The addresses to send money to. Balances update on their own." },
  { href: "/vaults", label: "Vaults", icon: Wallet, group: "Move money", about: "Where the money sits, and the rules for moving it." },
  { href: "/tokens", label: "Tokens", icon: Coins, group: "Move money", about: "Balances read from chain when this page opens. A new token needs two Admins before anyone can send it." },
  { href: "/destinations", label: "Destinations", icon: ContactRound, group: "Move money", about: "The only addresses this wallet may send to." },
  { href: "/operations", label: "Operations", icon: Workflow, group: "Check and audit", about: "Signing, broadcast and reconciliation, with a case for anything that needs attention." },
  { href: "/activity", label: "Activity", icon: History, group: "Check and audit", about: "Everything the custody service recorded, in order." },
  { href: "/audit", label: "Audit log", icon: ScrollText, group: "Check and audit", about: "Append-only record of every member, role, policy, proposal, approval and signing request in this console." },
  { href: "/team", label: "Team & access", icon: Users, group: "Set up", about: "Who can sign in, what each role may do, and which vaults each person reaches." },
  { href: "/setup/networks", label: "Networks", icon: Globe, group: "Set up", about: "The networks this install reads, and the mainnet lock." },
  { href: "/wallet", label: "Super wallet", icon: LockKeyhole, group: "Set up", about: "Wallets one person signs for together with the service." },
  { href: "/administration", label: "Administration", icon: Settings2, group: "Set up", about: "Policies, signers, recovery, integrations and freshness limits." },
  { href: "/inventory", label: "Address inventory", icon: List, group: "Set up", about: "Public addresses you watch. Your current custodian keeps control." },
  { href: "/readiness", label: "Readiness", icon: ShieldCheck, group: "Set up", about: "What must be verified before real funds." },
];

/** The screen a path belongs to: the longest matching entry, so
 * `/setup/networks` is Networks and not Getting started. */
export function screenFor(pathname: string): Screen {
  const path = pathname.startsWith("/cases/") ? "/operations" : pathname;
  return (
    screens
      .filter((s) => path === s.href || path.startsWith(`${s.href}/`))
      .sort((a, b) => b.href.length - a.href.length)[0] ??
    screens.find((s) => s.href === "/overview")!
  );
}
