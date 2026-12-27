/**
 * What the console knows about each public network the local stack can run
 * against: its name, explorer links, faucets, and how to turn the catalog's
 * address and asset identities into something a person can paste.
 *
 * Simulator networks (`evm-31337`, `solana-devsim`) have no explorer or
 * faucet; every helper returns `null` for them. Tests:
 * `tests/networks.test.ts`.
 */
import bs58 from "bs58";
import { ripemd160 } from "@noble/hashes/legacy.js";
import { sha256 } from "@noble/hashes/sha2.js";
import type { LocalAsset, LocalWallet } from "./custody-model";

type Chain = "evm" | "solana" | "bitcoin" | "xrpl";

/** A public test network the stack registers in its catalog. */
export type PublicNetwork = {
  chain: Chain;
  name: string;
  /** Explorer origin and path prefix, without a trailing slash; `null` when
   * the network has none. */
  explorer: string | null;
  /** Query string every explorer URL needs, such as `?cluster=devnet`. */
  explorerQuery: string;
  /** Explorer path segments for an address and a transaction, when not
   * `address` and `tx`. */
  paths?: { address: string; tx: string };
  faucets: { label: string; url: string }[];
};

/** Keyed by catalog `network_id`. */
export const publicNetworks: Record<string, PublicNetwork> = {
  "evm-11155111": {
    chain: "evm",
    name: "Ethereum Sepolia",
    explorer: "https://sepolia.etherscan.io",
    explorerQuery: "",
    faucets: [
      {
        label: "Sepolia ETH faucet",
        url: "https://cloud.google.com/application/web3/faucet/ethereum/sepolia",
      },
      { label: "Sepolia USDC faucet", url: "https://faucet.circle.com" },
    ],
  },
  "solana-EtWTRABZ": {
    chain: "solana",
    name: "Solana devnet",
    explorer: "https://explorer.solana.com",
    explorerQuery: "?cluster=devnet",
    faucets: [
      // The devnet RPC airdrop answers 410 Gone, so people use the web faucet.
      { label: "Devnet SOL faucet", url: "https://faucet.solana.com" },
      { label: "Devnet USDC faucet", url: "https://faucet.circle.com" },
    ],
  },
  // shortcut: named by the internal chain's current genesis, update it when that chain is reset.
  "solana-48e8a6FH": {
    chain: "solana",
    name: "Singularity",
    explorer: null,
    explorerQuery: "",
    faucets: [],
  },
  "bitcoin-signet": {
    chain: "bitcoin",
    name: "Bitcoin signet",
    explorer: "https://mempool.space/signet",
    explorerQuery: "",
    faucets: [{ label: "Signet BTC faucet", url: "https://signetfaucet.com" }],
  },
  "xrpl-testnet": {
    chain: "xrpl",
    name: "XRPL testnet",
    explorer: "https://testnet.xrpl.org",
    explorerQuery: "",
    paths: { address: "accounts", tx: "transactions" },
    faucets: [{ label: "Testnet XRP faucet", url: "https://xrpl.org/resources/dev-tools/xrp-faucets" }],
  },
};

function link(networkId: string, path: string) {
  const n = publicNetworks[networkId];
  return n?.explorer ? `${n.explorer}/${path}${n.explorerQuery}` : null;
}

/**
 * Explorer URL for a transaction id as the custody API reports it. The API
 * writes Solana signatures and Bitcoin txids as `0x` hex of their raw bytes;
 * Solana explorers want base58, and Bitcoin explorers want the txid in
 * reversed byte order, as Bitcoin Core displays it.
 */
export function explorerTxUrl(networkId: string, txId: string) {
  const n = publicNetworks[networkId];
  if (!n) return null;
  return link(networkId, `${n.paths?.tx ?? "tx"}/${displayTxId(n.chain, txId)}`);
}

/** The transaction id in the form the network's explorer shows. */
export function displayTxId(chain: Chain, txId: string) {
  const hex = /^0x[0-9a-fA-F]+$/.test(txId) ? txId.slice(2) : null;
  if (!hex) return txId;
  if (chain === "solana") return bs58.encode(hexBytes(hex));
  if (chain === "bitcoin") return hexBytes(hex).reverse().reduce((s, b) => s + b.toString(16).padStart(2, "0"), "");
  return txId;
}

/** Explorer URL for an address on a public network. */
export function explorerAddressUrl(networkId: string, address: string) {
  const n = publicNetworks[networkId];
  return n ? link(networkId, `${n.paths?.address ?? "address"}/${address}`) : null;
}

/**
 * How to find the address to send test funds to. EVM and Solana wallets
 * show their address. A Bitcoin wallet bootstrapped now shows its signet
 * address (`tb1…`); one bootstrapped earlier shows its `wpkh(<pubkey>)`
 * output descriptor, whose receive address is the P2WPKH address of that
 * key. Returns `null` for any other Bitcoin display.
 *
 * Verify: `npm test` ("funding addresses and token identities").
 */
export function fundingAddress(wallet: Pick<LocalWallet, "network_id" | "address_display">) {
  const n = publicNetworks[wallet.network_id];
  if (n?.chain !== "bitcoin") return wallet.address_display;
  if (/^tb1[02-9ac-hj-np-z]{39,59}$/.test(wallet.address_display)) return wallet.address_display;
  const key = /^wpkh\((0[23][0-9a-f]{64})\)(#[0-9a-z]{8})?$/.exec(wallet.address_display)?.[1];
  if (!key) return null;
  const program = ripemd160(sha256(hexBytes(key)));
  return segwitV0("tb", program);
}

/**
 * The asset's on-chain identity as people paste it: `null` for a native
 * coin, the ERC-20 contract address, or the SPL mint in base58.
 */
export function assetIdentity(asset: LocalAsset["asset"]) {
  if (asset === "native") return null;
  if ("erc20" in asset) return asset.erc20.contract;
  return bs58.encode(hexBytes(asset.spl_token.mint.replace(/^0x/, "")));
}

/** Explorer URL for a token contract or mint; `null` for native coins. */
export function explorerAssetUrl(networkId: string, asset: LocalAsset["asset"]) {
  const id = assetIdentity(asset);
  if (!id) return null;
  return link(networkId, `${publicNetworks[networkId]?.chain === "evm" ? "token" : "address"}/${id}`);
}

function hexBytes(hex: string) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

// BIP 173 bech32 for a version 0 witness program.
const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
function polymod(values: number[]) {
  const g = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= g[i];
  }
  return chk;
}
function segwitV0(hrp: string, program: Uint8Array) {
  const words = [0];
  let acc = 0;
  let bits = 0;
  for (const byte of program) {
    acc = (acc << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      words.push((acc >>> bits) & 31);
    }
  }
  if (bits) words.push((acc << (5 - bits)) & 31);
  const expanded = [...hrp].map((c) => c.charCodeAt(0) >> 5).concat(0, [...hrp].map((c) => c.charCodeAt(0) & 31));
  const mod = polymod([...expanded, ...words, 0, 0, 0, 0, 0, 0]) ^ 1;
  const checksum = Array.from({ length: 6 }, (_, i) => (mod >>> (5 * (5 - i))) & 31);
  return `${hrp}1${[...words, ...checksum].map((w) => CHARSET[w]).join("")}`;
}
