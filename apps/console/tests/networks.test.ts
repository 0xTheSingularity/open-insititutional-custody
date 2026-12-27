// The live testnet catalog and status from PR #76 (`/local/v1/catalog`,
// `/local/v1/status`), and the address forms people paste into faucets and
// explorers. Expected addresses come from the running stack, not this code.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  balanceFor,
  catalogNetwork,
  readCatalog,
  readStatus,
} from "../src/lib/custody-model";
import {
  assetIdentity,
  displayTxId,
  explorerAddressUrl,
  explorerTxUrl,
  fundingAddress,
} from "../src/lib/networks";

const fixture = (name: string) =>
  JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8"));

test("the testnet catalog and status are read, with tokens and Bitcoin", () => {
  const catalog = readCatalog(fixture("testnet-catalog.json"));
  assert.equal(catalogNetwork(catalog), "testnet");
  assert.deepEqual(
    catalog.profiles.map((p) => p.adapter_id),
    ["evm", "solana", "bitcoin"],
  );
  const status = readStatus(fixture("testnet-status.json"));
  const bitcoin = catalog.wallets.find((w) => w.network_id === "bitcoin-signet")!;
  assert.equal(balanceFor(status, bitcoin, "native-bitcoin")?.holdings?.settled, "0");
  // A catalog whose environment and network disagree is refused, so a
  // mainnet install can never be shown as a test one.
  assert.throws(() => readCatalog({ ...fixture("testnet-catalog.json"), network: "mainnet" }));
  assert.throws(() => readCatalog({ ...fixture("testnet-catalog.json"), mainnet: true }));
});

test("a refused holdings row is kept and matched by network", () => {
  const raw = fixture("testnet-status.json");
  raw.balances[0].holdings = null;
  raw.balances[0].holdings_error = "RecoveryRequired";
  const status = readStatus(raw);
  const catalog = readCatalog(fixture("testnet-catalog.json"));
  const evm = catalog.wallets.find((w) => w.network_id === "evm-11155111")!;
  assert.equal(balanceFor(status, evm, "native-evm")?.holdings_error, "RecoveryRequired");
  // Without its network and asset, a refused row is not accepted.
  delete raw.balances[0].network_id;
  assert.throws(() => readStatus(raw));
});

test("funding addresses and token identities are what faucets expect", () => {
  const catalog = readCatalog(fixture("testnet-catalog.json"));
  const address = (network: string) =>
    fundingAddress(catalog.wallets.find((w) => w.network_id === network)!);
  // The Bitcoin wallet is a wpkh descriptor; its signet P2WPKH address.
  assert.equal(address("bitcoin-signet"), "tb1qur2jxgjlk8udy3rp9y4xq7lju2hk87l5nanns8");
  assert.equal(address("evm-11155111"), "0x546F0dED7DCd2489575eD2b574ef5F50ee445849");
  const usdc = catalog.assets.find((a) => a.asset_id === "solana-usdc")!;
  assert.equal(assetIdentity(usdc.asset), "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU");
  assert.equal(fundingAddress({ network_id: "bitcoin-signet", address_display: "pkh(03ab)" }), null);
  // A wallet bootstrapped after the stack stored its signet address shows it
  // as is; a mainnet address is refused on signet.
  const signet = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
  assert.equal(fundingAddress({ network_id: "bitcoin-signet", address_display: signet }), signet);
  assert.equal(
    fundingAddress({ network_id: "bitcoin-signet", address_display: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4" }),
    null,
  );
});

test("explorer links use each network's own id format", () => {
  assert.equal(
    explorerTxUrl("bitcoin-signet", "0x0102ff"),
    "https://mempool.space/signet/tx/ff0201",
  );
  assert.equal(displayTxId("evm", "0xabc1"), "0xabc1");
  // Singularity has no explorer: no link, but ids still show as base58.
  assert.equal(explorerTxUrl("solana-48e8a6FH", "0x0102"), null);
  assert.equal(displayTxId("solana", "0x0102"), "5T");
  assert.equal(
    explorerAddressUrl("solana-EtWTRABZ", "6TSpcbR5ahWx4aqFG6oDNT1iMSb2Qz8dkiBSX2xmqL62"),
    "https://explorer.solana.com/address/6TSpcbR5ahWx4aqFG6oDNT1iMSb2Qz8dkiBSX2xmqL62?cluster=devnet",
  );
  assert.equal(explorerTxUrl("evm-31337", "0xabc1"), null);
  // The XRPL explorer names its pages `accounts` and `transactions`, and
  // the API already reports the hash as rippled displays it.
  assert.equal(
    explorerAddressUrl("xrpl-testnet", "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe"),
    "https://testnet.xrpl.org/accounts/rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
  );
  assert.equal(
    explorerTxUrl("xrpl-testnet", "E08D6E9754025BA2534A78707605E0601F03ACE063687A0CA1BDDACFCD1698C7"),
    "https://testnet.xrpl.org/transactions/E08D6E9754025BA2534A78707605E0601F03ACE063687A0CA1BDDACFCD1698C7",
  );
});
