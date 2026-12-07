# HSM key protection and TEE attestation (opt-in)

> **Not audited; never use with real funds.** This is the software half of
> RFC 0001 §7 (gap `0001-13` in [`rfc-gap-audit.json`](rfc-gap-audit.json)).
> It was tested against **SoftHSM2**, a software PKCS#11 token that keeps
> its keys in files on the same machine. The attestation tests use
> documents signed by a **test CA**, plus one real AWS sample document
> checked as of its own timestamp. **No hardware HSM and no Nitro enclave
> has run this code.** Read "What stays open" before you rely on any of it.

## What it does

Two independent opt-ins:

1. **PKCS#11 key protection.** A signer's share-sealing key, and the
   authority's and gateway's at-rest keys, live in a PKCS#11 token. Sealing
   and opening run inside the token (`CKM_AES_GCM`), and the key bytes never
   enter the node's process. The key is generated in the token as sensitive
   and not extractable. On every start the node refuses a key that is, or
   ever was, extractable or not sensitive (`CKA_NEVER_EXTRACTABLE`,
   `CKA_ALWAYS_SENSITIVE`).
2. **TEE attestation of approved builds.** A roster node can carry
   `required_attestation: aws_nitro_enclaves`. The admin quorum signs that
   field, like the rest of the roster. Such a node must present an AWS Nitro
   Enclaves attestation document that passes all of these checks:
   - It chains to a pinned root.
   - It is not from a debug enclave.
   - Its measurement over PCR0–PCR2 is one of the node's
     `approved_build_hashes`.
   - Its `user_data` binds the node, its transport key and its signer
     instance generation.
   - It is recent enough.

   The signer core checks the document before it opens its sealing key.
   `oic-node ceremony` checks every signer again, with its own pinned root,
   before any share is dealt (RFC 0001 A38).

| Piece | Where |
| --- | --- |
| Sealing seam: `KeyProtection`, `AtRestKey::protected` | [`crates/at-rest`](../crates/at-rest/src/lib.rs) |
| PKCS#11 backend: `Pkcs11KeyProtection` | [`crates/key-protection-pkcs11`](../crates/key-protection-pkcs11/src/lib.rs) |
| Providers that seal shares through it: `with_key_protection` | `crates/crypto-provider-{frost-ed25519,cggmp24-secp256k1,dev}` (`seal.rs`, identical copies) |
| Roster requirement: `Node.required_attestation`, `AttestationPlatform` | [`crates/membership`](../crates/membership/src/lib.rs) |
| `AttestationVerifier`, `NitroVerifier`, `require_attested_build`, `AttestationBinding` | [`crates/tee-attestation`](../crates/tee-attestation/src/lib.rs) |
| Node-runner wiring: `node.json` `key_protection`, `tee_attestation` | [`services/node-runner`](../services/node-runner/src/files.rs) |

## How to use it with the node runner

### Keep every sealing key in a token

1. Initialize a token and put its user PIN in a file only you can read:

   ```sh
   softhsm2-util --init-token --free --label oic-dev --so-pin "$SO_PIN" --pin "$USER_PIN"
   printf '%s\n' "$USER_PIN" > token.pin && chmod 600 token.pin
   ```

2. Provision with the token. `provision` generates one AES-256 key per
   signer (`oic-dev-node-N-share-sealing`) and per authority and gateway
   (`oic-dev-node-N-at-rest`) inside the token. It writes no `sealing.key`
   or `storage.key` file:

   ```sh
   oic-node provision --out topology --address … \
     --pkcs11-module /usr/lib/softhsm/libsofthsm2.so \
     --pkcs11-token oic-dev --pkcs11-pin-file "$PWD/token.pin"
   ```

3. Run the nodes with the token's environment, for example
   `SOFTHSM2_CONF=…`. Signers seal and open shares through the token, so
   shares on disk start with `OICSEAL2`. The authority and the gateway seal
   their Class C stores through the token (`OIC/SEALED\0\2`).

### Require attestation of every signer

1. Build the enclave image and read its PCR0–PCR2, for example with
   `nitro-cli describe-eif`. Then compute the approved build hash:
   `oic-node tee-measurement --pcr0 … --pcr1 … --pcr2 …`.
2. Provision with that hash. The roster then requires
   `aws_nitro_enclaves` attestation of each signer and lists the hash among
   its approved builds:

   ```sh
   oic-node provision … --tee-measurement <hash> [--tee-root-certificate root.pem] [--tee-max-age 600]
   ```

   Without `--tee-root-certificate`, the cores pin the AWS Nitro Enclaves
   Root-G1 certificate. Its SHA-256 is `641a0321…8f79bb5b`, as AWS publishes.
3. For each signer, print the `user_data` its document must carry:
   `oic-node attestation-binding --dir topology/node-N`. The enclave passes
   it to the Nitro Secure Module when it requests its document, and the
   launcher writes the document to `topology/node-N/tee/attestation.cbor`.
   **This step needs Nitro hardware and is not built.** The binding includes
   the signer instance generation, so after `oic-node readmit` every signer
   needs a new document.
4. Start the signers. A core refuses to start, before it touches its
   sealing key, in any of these cases:
   - There is no document.
   - The document is from a debug enclave.
   - It reports another image.
   - It was made for another node or generation.
   - It comes from another CA.
   - It is stale.
   - `node.json` drops the `tee_attestation` section that the roster
     requires.
5. Generate the chain key:
   `oic-node ceremony --base topology [--tee-root-certificate root.pem]`.
   The ceremony checks every signer's document with the root *its operator*
   pins, and opens nothing if any check fails.

## How to use it from code

```rust
// Class C store sealed in the token.
let key = AtRestKey::protected(Arc::new(Pkcs11KeyProtection::open(&Pkcs11Config::with_pin_file(module, token, label, pin_file)?)?));
// Shares sealed in the token.
let provider = FrostEd25519Provider::with_key_protection(participant, Arc::new(Pkcs11KeyProtection::open(&config)?), Box::new(OsRng))?;
// A relying party admitting a node.
let attested = require_attested_build(&roster, &node_id, &document, &NitroVerifier::aws_root_g1(), now, max_age, Some(&nonce))?;
```

`require_attested_build` expects a roster that `validate_roster` already
accepted. Pass a nonce whenever the relying party can send one: the
node-runner flow reads a document from a file, so it relies on `max_age`
alone.

## Formats

- **Token-sealed record:**
  `"OICP11G1" ‖ IV(12) ‖ AES-256-GCM ciphertext ‖ tag(16)`. The caller's AAD
  is authenticated. IVs are random, so one key must seal fewer than 2³²
  records (NIST SP 800-38D).
- **Provider shares:** `"OICSEAL1" ‖ …` (software key, unchanged) or
  `"OICSEAL2" ‖ backend output` (key protection). Both kinds bind the same
  AAD: format, backend, key, epoch and participant. A share sealed by one
  kind of key does not open with the other.
- **At-rest records:** `OIC/SEALED\0\1 ‖ …` (software, unchanged) or
  `OIC/SEALED\0\2 ‖ backend output`.
- **Measurement:**
  `domain_hash("OIC/TEE_MEASUREMENT/v1", {platform, pcr0, pcr1, pcr2})`.
- **Binding:**
  `domain_hash("OIC/TEE_BINDING/v1", {institution_id, environment_id, node_id, signer_instance_generation, transport_key})`.
  The document's `user_data` must be exactly these 32 bytes.

## Tests

```sh
cargo test -p oic-at-rest -p oic-key-protection-pkcs11 -p oic-tee-attestation -p oic-membership
cargo test -p oic-crypto-provider-dev -p oic-crypto-provider-frost-ed25519 -p oic-crypto-provider-cggmp24-secp256k1 --lib seal
cargo test -p oic-service-node-runner --test hardware
cargo test -p oic-service-node-runner --test topology token_sealed -- --ignored --nocapture   # minutes
OIC_REGENERATE_NITRO_FIXTURES=1 cargo test -p oic-tee-attestation --test nitro   # rewrite recorded test-CA documents
```

The PKCS#11 and node-runner tests need SoftHSM2 (`.agents/setup` and CI
install it). They fail, rather than skip, when it is missing. Set
`OIC_PKCS11_MODULE` to use a module at another path.

What the tests show:

- **`oic-key-protection-pkcs11`, against SoftHSM2:**
  - The generated key is sensitive and never extractable. Reading
    `CKA_VALUE`, wrapping it out and raising `CKA_EXTRACTABLE` all fail.
  - Records decrypt inside the token.
  - A changed AAD or byte, or another key, is refused.
  - Keys that were ever extractable, or were imported in the clear, are
    refused at open.
  - An authority store and a FROST 2-of-3 DKG seal through per-participant
    token keys, and fresh instances reload them.

  Two mutations were each caught: generating an extractable key, and
  skipping the `CKA_NEVER_EXTRACTABLE` check.
- **`oic-tee-attestation`:**
  - The real AWS sample document, a debug enclave from
    aws-samples/aws-iot-validate-enclave-attestation (MIT-0), verifies to
    the real AWS root as of its timestamp. A day later it fails its
    certificate validity, a changed byte fails it, and the roster check
    refuses it because it is debug.
  - The recorded test-CA documents match their generator byte for byte.
  - Each check is shown failing on its own:
    - The pinned root, a forged intermediate, a non-CA issuer, and a
      path-length violation.
    - The validity of each certificate.
    - Twelve malformed payloads, the header, and the tag.
    - The binding, the nonce, the age, and the approved measurement.

  Seven verifier mutations were each caught.
- **`oic-service-node-runner`:**
  - `hardware` drives the real `oic-node core` process through every
    refusal and one successful start.
  - The ignored `topology` test runs six processes with token-sealed keys
    and attested signers. A ceremony that pins the AWS root refuses
    test-CA documents. With the test root, the ceremony generates the key,
    and each share on disk is `OICSEAL2 ‖ OICP11G1 …`.

## What stays open

What needs real hardware, and is not exercised:

- **A hardware HSM.** SoftHSM2 shows that the PKCS#11 calls are correct. It
  gives no hardware protection: its token is a directory of files. CloudHSM,
  YubiHSM and others may differ in which mechanisms and attributes they
  support (for example, AES-GCM IV handling and `C_GetAttributeValue` on
  sensitive keys).
- **A Nitro enclave.** Requesting a document from the Nitro Secure Module
  (`/dev/nsm`), vsock plumbing, building enclave images, and KMS
  attestation-conditioned key release (RFC 0001 S14) are not built. The
  verifier has seen one real AWS document, from a debug enclave in 2023. It
  has never seen a production-mode document from AWS.

Built only as far as described:

- **Where enforcement happens.** The core's attestation check runs inside
  the process it attests, so it stops a misdeployed image, not a
  compromised host that skips the check. A real deployment needs an
  enforcement point outside the enclave that holds the sealing key back,
  such as a KMS key policy conditioned on PCRs. The ceremony's check is
  outside the attested process, but in this development topology it reads
  the documents from the signers' directories on the same machine.
- **Peers.** Peers do not demand attestation on the transport (`Hello`
  carries only the build hash) or when a session opens. Witness exports do
  not include documents.
- **Freshness.** The node-runner flow uses a document from a file, checked
  by age. Nonce challenges exist in the API, not in the runner. Attestation
  does not stop state rollback (RFC 0001 §7.1).
- **Shares in memory.** Shares are decrypted into signer-core memory while
  loaded. An HSM cannot run the FROST or cggmp24 rounds (RFC 0001 §7.1).

Not built:

- Migrating already software-sealed shares into a token. Switching a node
  means a new key ceremony.
- Revocation checks: AWS publishes none for this PKI.
- Other TEE platforms (SGX, TDX, SEV-SNP).
- Transport, peer, audit and admin keys still live in files (RFC 0003
  §16.3 suggests an HSM where Ed25519 is supported).
- The token PIN is a file on the node.
- Per-user super-wallet validator state is still memory-only
  ([super-wallet-user-share.md](super-wallet-user-share.md)).

Gate D (external audit, HSM hardware, operators) remains external.
