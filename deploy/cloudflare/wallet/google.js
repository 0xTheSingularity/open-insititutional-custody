/**
 * Google Cloud KMS without a stored key: the visitor's own Cloudflare Access
 * sign-in is exchanged for a short-lived Google token (deploy/gcp/main.tf).
 */
async function googleToken(provider, signIn) {
  const reply = await fetch("https://sts.googleapis.com/v1/token", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      grantType: "urn:ietf:params:oauth:grant-type:token-exchange",
      audience: `//iam.googleapis.com/${provider}`,
      scope: "https://www.googleapis.com/auth/cloud-platform",
      requestedTokenType: "urn:ietf:params:oauth:token-type:access_token",
      subjectTokenType: "urn:ietf:params:oauth:token-type:jwt",
      subjectToken: signIn,
    }),
  });
  const body = await reply.json().catch(() => ({}));
  if (!reply.ok) throw new Error(`Google refused the sign-in: ${reply.status} ${body.error_description ?? ""}`);
  return body.access_token;
}

const toBase64 = (bytes) => btoa(String.fromCharCode(...bytes));
const fromBase64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

/** Wraps the wallet's data key with the KMS key `name`. */
export function kms({ provider, name }) {
  const call = async (action, body, signIn) => {
    const reply = await fetch(`https://cloudkms.googleapis.com/v1/${name}:${action}`, {
      method: "POST",
      headers: { Authorization: `Bearer ${await googleToken(provider, signIn)}`, "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const answer = await reply.json().catch(() => ({}));
    if (!reply.ok) throw new Error(`KMS refused to ${action}: ${reply.status} ${answer.error?.message ?? ""}`);
    return answer;
  };
  return {
    wrap: async (raw, signIn) => (await call("encrypt", { plaintext: toBase64(raw) }, signIn)).ciphertext,
    unwrap: async (wrapped, signIn) => fromBase64((await call("decrypt", { ciphertext: wrapped }, signIn)).plaintext),
  };
}
