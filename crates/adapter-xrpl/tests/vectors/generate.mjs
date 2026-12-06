// Regenerates xrpljs.json, the reference vectors tests/differential.rs
// compares oic-adapter-xrpl against. Run from this directory:
//
//   npm ci && node generate.mjs > xrpljs.json
//
// Versions are pinned in package.json. The output is deterministic
// (fixed seeds, Ed25519 signatures are deterministic).
import codec from "ripple-binary-codec";
import keypairs from "ripple-keypairs";
import xrpl from "xrpl";
import { readFileSync } from "node:fs";

const version = (name) => JSON.parse(readFileSync(new URL(`./node_modules/${name}/package.json`, import.meta.url))).version;

function wallet(byte) {
  const seed = keypairs.generateSeed({ entropy: new Uint8Array(16).fill(byte), algorithm: "ed25519" });
  const kp = keypairs.deriveKeypair(seed);
  return { seed, ...kp, address: keypairs.deriveAddress(kp.publicKey) };
}

const sender = wallet(1);
const dest = wallet(2);

const base = {
  TransactionType: "Payment",
  Flags: 0,
  Account: sender.address,
  Destination: dest.address,
  SigningPubKey: sender.publicKey,
};

const cases = [
  { name: "mainnet-untagged", tx: { ...base, Sequence: 1, LastLedgerSequence: 120, Amount: "1000000", Fee: "12" } },
  { name: "tagged", tx: { ...base, Sequence: 4_294_967_295, DestinationTag: 4_000_000_001, LastLedgerSequence: 4_000_000, Amount: "100000000000000000", Fee: "10" } },
  { name: "network-id-above-1024", tx: { ...base, NetworkID: 21_338, Sequence: 77, DestinationTag: 0, LastLedgerSequence: 99, Amount: "1", Fee: "5000" } },
];

const vectors = cases.map(({ name, tx }) => {
  const unsigned = codec.encode(tx);
  const signing = codec.encodeForSigning(tx);
  const signature = keypairs.sign(signing, sender.privateKey);
  const signedTx = { ...tx, TxnSignature: signature };
  const signed = codec.encode(signedTx);
  return {
    name,
    tx,
    unsigned_hex: unsigned,
    signing_hex: signing,
    signature_hex: signature,
    signed_hex: signed,
    hash: xrpl.hashes.hashSignedTx(signed),
    verifies: keypairs.verify(signing, signature, sender.publicKey),
  };
});

// Payments xrpl.js encodes but this adapter must refuse, with the error code it must give.
const refusals = [
  { name: "send-max", code: "UnsupportedCapability", tx: { ...base, Sequence: 1, LastLedgerSequence: 9, Amount: "10", Fee: "10", SendMax: "11" } },
  { name: "memos", code: "UnsupportedCapability", tx: { ...base, Sequence: 1, LastLedgerSequence: 9, Amount: "10", Fee: "10", Memos: [{ Memo: { MemoData: "AB" } }] } },
  { name: "iou-amount", code: "UnsupportedCapability", tx: { ...base, Sequence: 1, LastLedgerSequence: 9, Fee: "10", Amount: { currency: "USD", issuer: dest.address, value: "1" } } },
  { name: "ticket", code: "UnsupportedCapability", tx: { ...base, Sequence: 0, TicketSequence: 5, LastLedgerSequence: 9, Amount: "10", Fee: "10" } },
  { name: "account-set", code: "UnsupportedCapability", tx: { TransactionType: "AccountSet", Flags: 0, Account: sender.address, SigningPubKey: sender.publicKey, Sequence: 1, LastLedgerSequence: 9, Fee: "10" } },
  { name: "no-last-ledger-sequence", code: "UnverifiableTransaction", tx: { ...base, Sequence: 1, Amount: "10", Fee: "10" } },
].map(({ name, code, tx }) => ({ name, code, hex: codec.encode(tx) }));

const out = {
  generator: "crates/adapter-xrpl/tests/vectors/generate.mjs",
  versions: Object.fromEntries(["ripple-binary-codec", "ripple-keypairs", "xrpl"].map((n) => [n, version(n)])),
  sender: { private_key: sender.privateKey, public_key: sender.publicKey, address: sender.address },
  destination: { public_key: dest.publicKey, address: dest.address },
  vectors,
  refusals,
};
process.stdout.write(JSON.stringify(out, null, 2) + "\n");
