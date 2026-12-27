// Stand-in for the approver's signing module. It signs nothing, and the
// visitor's own passkeys are never asked for.
navigator.credentials.get = async () => {
  const none = new ArrayBuffer(0);
  return { response: { authenticatorData: none, clientDataJSON: none, signature: none } };
};
export default async () => {};
export function reviewPackage(_trust, bytes, now) {
  const x = JSON.parse(new TextDecoder().decode(bytes));
  return JSON.stringify({ ...x.card, evidence_age_seconds: Number(now) - x.evidence.observed_at });
}
export const passkeyRequest = () => JSON.stringify({ body: {}, challenge: "00" });
export const passkeyGrant = () => "{}";
// The page imports this for wallets without approval keys; the demo has one.
export class ApproverSession {}
