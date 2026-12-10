import { notFound } from "next/navigation";
import Console from "../../console";
import { WALLET_TABS } from "@/lib/super-wallet";

/**
 * Super wallet tabs: `/wallet` (Enroll) and `/wallet/{approve,rotate,
 * backup,escrow,agent}`. Answers 404 for any other tab; the client
 * {@link Console} renders the screen (`components/super-wallet`).
 */
export default async function WalletPage({
  params,
}: {
  params: Promise<{ tab?: string[] }>;
}) {
  const { tab = [] } = await params;
  if (tab.length > 1 || (tab.length === 1 && !WALLET_TABS.some((t) => t.slug && t.slug === tab[0])))
    notFound();
  return <Console />;
}
