/**
 * Checked chain addresses. `addressBytes("solana", text)` returns the bytes
 * as `0x` hex, the form custody records use, or null when it cannot be one.
 * Singularity uses Solana addresses. Those carry no checksum, so a typo can
 * still be a valid address: people must compare the whole text.
 *
 * Verify: `npm test -- --test-name-pattern "address"` in `apps/console`.
 */
import { keccak_256 } from "@noble/hashes/sha3.js";
import bs58 from "bs58";

export function addressBytes(family: "evm" | "solana", address: string): string | null {
  if (family === "solana") {
    try {
      const bytes = address.length <= 44 ? bs58.decode(address) : [];
      return bytes.length === 32 ? `0x${Buffer.from(bytes).toString("hex")}` : null;
    } catch {
      return null;
    }
  }
  if (!/^0x[0-9a-fA-F]{40}$/.test(address)) return null;
  const hex = address.slice(2);
  const hash = Buffer.from(keccak_256(new TextEncoder().encode(hex.toLowerCase()))).toString("hex");
  // All one case carries no checksum; mixed case must match it (EIP-55).
  const checked =
    hex === hex.toLowerCase() ||
    hex === hex.toUpperCase() ||
    [...hex].every((char, i) => !/[a-f]/i.test(char) || (char === char.toUpperCase()) === Number.parseInt(hash[i], 16) >= 8);
  return checked ? `0x${hex.toLowerCase()}` : null;
}
