//! DEVELOPMENT ONLY provisioning for the reference D1 topology.
//!
//! One command writes every node's directory on one machine, so by
//! construction nothing here is an independent production domain (RFC 0002
//! §9). Production provisioning happens per security domain and is out of
//! scope for this runner. Secrets are written once, mode 0600, under a
//! mode 0700 directory, and never printed.

use crate::files::{self, NodeConfig, ProvisionedRoots, Role};
use ed25519_dalek::SigningKey;
use oic_adapter_api::ChainAdapter;
use oic_crypto_provider::CryptoProvider as _;
use oic_crypto_provider_cggmp24_secp256k1::{Cggmp24Secp256k1Provider, Primes};
use oic_crypto_provider_frost_ed25519::FrostEd25519Provider;
use oic_domain_types::*;
use oic_membership::{Activation, AdminTrust, ChannelSpec, Committee, CommitteeKind, Node, PeerClass, RosterBody, SignedRoster, TrustDomain, roster_hash};
use rand::rngs::OsRng;
use rand::RngCore as _;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;

/// Number of signers; they are nodes 0 to `SIGNERS - 1`.
pub const SIGNERS: usize = 3;
/// Index of the gateway node.
pub const GATEWAY: usize = 3;
/// Index of the authority node.
pub const AUTHORITY: usize = 4;
/// Index of the witness node.
pub const WITNESS: usize = 5;
/// Total nodes in the reference topology.
pub const NODES: usize = 6;

/// Opt-in hardware profiles for [`provision`]; `Default` is the plain
/// software profile (key files on disk, no attestation).
#[derive(Clone, Debug, Default)]
pub struct ProvisionOptions {
    /// Keep every sealing key in this PKCS#11 token instead of key files.
    pub pkcs11: Option<Pkcs11Provision>,
    /// Require AWS Nitro attestation of every signer.
    pub tee: Option<TeeProvision>,
    /// The chain the signers hold a key for (default Solana).
    pub chain: files::Chain,
}

/// The token [`provision`] generates keys in: one AES-256 key per signer
/// (`oic-dev-node-N-share-sealing`) and per authority and gateway
/// (`oic-dev-node-N-at-rest`). The token must already be initialized with a
/// user PIN, which `pin_file` (mode 0600) holds.
#[derive(Clone, Debug)]
pub struct Pkcs11Provision {
    /// The token's PKCS#11 module.
    pub module: std::path::PathBuf,
    /// The initialized token's label.
    pub token_label: String,
    /// A mode-0600 file holding the token's user PIN.
    pub pin_file: std::path::PathBuf,
}

/// The attestation every signer must present: its roster entry gets
/// `required_attestation: AwsNitroEnclaves` and `measurement` (from
/// `oic-node tee-measurement`) among its approved builds, and its
/// `node.json` points at `tee/attestation.cbor` in its directory.
#[derive(Clone, Debug)]
pub struct TeeProvision {
    /// The approved enclave measurement (`oic-node tee-measurement`).
    pub measurement: Hash32,
    /// The root the signer cores pin (DER or PEM); `None` pins the AWS
    /// Nitro Enclaves Root-G1 certificate.
    pub root_certificate: Option<std::path::PathBuf>,
    /// The oldest document a signer core accepts, in seconds.
    pub max_age_seconds: u64,
}

/// Where a signer's attestation document goes, relative to its directory.
pub const ATTESTATION_DOCUMENT: &str = "tee/attestation.cbor";

fn random_key() -> SigningKey {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    SigningKey::from_bytes(&bytes)
}

fn random_secret() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

fn public(key: &SigningKey) -> PublicKey {
    PublicKey { scheme: SchemeId::Ed25519Pure, bytes: key.verifying_key().to_bytes().to_vec().into() }
}

/// Write one directory per node under `out`. `addresses` must name one
/// listen address per node; the roster is signed over exactly those.
///
/// No chain key is generated here. The roster lists the `dev-chain-key`
/// committee and grants `mpc.ceremony` (channel 21) between signers; each
/// signer gets a sealing key, a `storage.key` for its sealed super wallet
/// per-user state, and an empty private `keys/` store, and
/// `roots.bin` enrolls no key yet. Generate the key among the running
/// signers with `oic-node ceremony` (see `ceremony.rs`).
///
/// Also writes `out/admin-ceremony/` (the dev admin keys; signer domain `i`
/// is administered by `dev-admin-{i % 3 + 1}`), `out/halt-floors/node-N`
/// (each signer's halt floor, initially 0) for `oic-node halt` and
/// `oic-node run --halt-floor`, and `out/witness-retained/` (the witness's
/// journal floor and the authority's commit-0 checkpoint) for
/// `oic-node run --retained` on the witness and `--witness-checkpoint` on the
/// authority (RFC 0003 §6.2, §12).
///
/// `options` opts in to the hardware profiles: with `pkcs11`, every sealing
/// key is generated inside the token and no `sealing.key` or `storage.key`
/// file is written; with `tee`, every signer must present an approved
/// attestation before its core opens its sealing key and before
/// `oic-node ceremony` deals it a share. Place each signer's document at
/// `<node dir>/tee/attestation.cbor`; producing a real one needs Nitro
/// hardware.
pub fn provision(out: &Path, addresses: &[SocketAddr], now: UnixSeconds, options: &ProvisionOptions) -> OicResult<()> {
    if addresses.len() != NODES {
        return Err(OicError::invalid_request(format!("the reference topology has {NODES} nodes; got {} addresses", addresses.len())));
    }
    let io = |e: std::io::Error| OicError::internal(format!("provisioning write failed: {e}"));
    std::fs::create_dir_all(out).map_err(io)?;

    // Identity and trust material. All of it is generated here, on one
    // machine, which is exactly why this is a development profile.
    let transport_keys: Vec<SigningKey> = (0..NODES).map(|_| random_key()).collect();
    let peer_keys: Vec<SigningKey> = (0..SIGNERS).map(|_| random_key()).collect();
    let attestation_keys: Vec<SigningKey> = (0..SIGNERS).map(|_| random_key()).collect();
    let audit_keys: Vec<SigningKey> = (0..SIGNERS).map(|_| random_key()).collect();
    let authority_key = random_key();
    // Network-process journal keys (RFC 0003 §9), distinct from the
    // signer-core audit keys above (R10).
    let net_audit_keys: Vec<SigningKey> = (0..NODES).map(|_| random_key()).collect();
    let admin_keys: Vec<(CredentialId, SigningKey)> =
        (1..=3u8).map(|n| (CredentialId::unchecked(format!("dev-admin-{n}")), random_key())).collect();

    // Each signer's sealing key. The chain key itself is generated later,
    // over the network, by the running signer cores (`oic-node ceremony`).
    let sealing: Vec<[u8; 32]> = (0..SIGNERS).map(|_| random_secret()).collect();
    let (backend, adapter): (_, Box<dyn ChainAdapter>) = match options.chain {
        files::Chain::Solana => (FrostEd25519Provider::with_os_rng(files::participant(0), random_secret())?.capabilities(), Box::new(oic_adapter_solana::SolanaAdapter)),
        files::Chain::Evm => (Cggmp24Secp256k1Provider::with_os_rng(files::participant(0), random_secret()).capabilities(), Box::new(oic_adapter_evm::EvmAdapter)),
    };
    let build_hash = adapter.manifest().verifier_build_hash;
    let nodes: Vec<Node> = (0..NODES)
        .map(|i| Node {
            node_id: files::node_id(i),
            domain_id: TrustDomainId::unchecked(format!("dev-domain-{i}")),
            roles: vec![files::role_of(i).membership_role()],
            transport_key: public(&transport_keys[i]),
            consensus_key: None,
            attestation_key: (i < SIGNERS).then(|| public(&attestation_keys[i])),
            address: addresses[i],
            peer_class: if i == WITNESS { PeerClass::Secondary } else { PeerClass::Primary },
            participant_keys: if i < SIGNERS {
                BTreeMap::from([(files::participant(i), public(&peer_keys[i]))])
            } else {
                BTreeMap::new()
            },
            required_attestation: (i < SIGNERS && options.tee.is_some()).then_some(oic_membership::AttestationPlatform::AwsNitroEnclaves),
            approved_build_hashes: match (i < SIGNERS, &options.tee) {
                (true, Some(tee)) => vec![build_hash, tee.measurement],
                (true, None) => vec![build_hash],
                (false, _) => vec![],
            },
            signer_instance_generation: Epoch(1),
        })
        .collect();
    let all = vec![oic_membership::Role::Gateway, oic_membership::Role::Signer, oic_membership::Role::Authority];
    let acl = |channel, sender_roles, receiver_roles| ChannelSpec { channel, sender_roles, receiver_roles, max_message_size: 65536, quota: 100 };
    let body = RosterBody {
        institution_id: files::institution(),
        environment_id: files::environment(),
        roster_epoch: 0,
        previous_roster_hash: Hash32::ZERO,
        genesis_hash: Hash32::ZERO,
        commonware_release: oic_membership::COMMONWARE_RELEASE.into(),
        wire_version: oic_membership::WIRE_VERSION,
        trust_domains: nodes
            .iter()
            .enumerate()
            .map(|(i, n)| TrustDomain {
                domain_id: n.domain_id.clone(),
                // Each signer domain gets its own administrator, so only that
                // credential can halt that signer (RFC 0003 §10.1).
                administrators: vec![admin_keys[i % admin_keys.len()].0.clone()],
                failure_domain_notes: "DEVELOPMENT ONLY: one machine, no independent domains".into(),
            })
            .collect(),
        nodes,
        // The chain key's committee at epoch 1 and at each later epoch a
        // refresh or repair moves to (RFC 0001 §6.1), all three signers.
        committees: (1..=files::KEY_EPOCHS)
            .map(|epoch| Committee {
                committee_id: CommitteeId::unchecked(if epoch == 1 { "dev-chain-key".to_string() } else { format!("dev-chain-key-{epoch}") }),
                kind: CommitteeKind::Key {
                    key_id: files::key_id(),
                    key_epoch: Epoch(epoch),
                    participants: (0..SIGNERS).map(files::participant).collect(),
                    backend: backend.clone(),
                },
                members: (0..SIGNERS).map(files::node_id).collect(),
                threshold: 2,
            })
            .chain([Committee {
                committee_id: CommitteeId::unchecked("dev-authority"),
                kind: CommitteeKind::AuthorityD1,
                members: vec![files::node_id(AUTHORITY)],
                threshold: 1,
            }])
            .collect(),
        channel_acl: vec![
            acl(0, all.clone(), all),
            acl(10, vec![oic_membership::Role::Gateway, oic_membership::Role::Signer], vec![oic_membership::Role::Gateway, oic_membership::Role::Signer]),
            acl(12, vec![oic_membership::Role::Gateway, oic_membership::Role::Authority], vec![oic_membership::Role::Gateway, oic_membership::Role::Authority]),
            acl(20, vec![oic_membership::Role::Signer], vec![oic_membership::Role::Signer]),
            // RFC 0003 §8.3: signers generate the chain key among themselves.
            acl(21, vec![oic_membership::Role::Signer], vec![oic_membership::Role::Signer]),
            // RFC 0003 §6.2: the authority publishes checkpoints to the witness.
            acl(30, vec![oic_membership::Role::Authority], vec![oic_membership::Role::Witness]),
        ],
        tolerated_domain_compromises: 1,
        activation: Activation { not_before: now, authority_commit_reference: None },
    };
    let hash = roster_hash(&body)?;
    let signatures = admin_keys[..2]
        .iter()
        .map(|(id, key)| {
            use ed25519_dalek::Signer as _;
            CredentialSignature {
                credential_id: id.clone(),
                signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: key.sign(hash.as_ref()).to_bytes().to_vec().into() },
            }
        })
        .collect();
    let roster = SignedRoster { body, signatures };
    let admins = AdminTrust {
        threshold: 2,
        credentials: admin_keys.iter().map(|(id, key)| (id.clone(), public(key))).collect(),
    };
    let roots = ProvisionedRoots {
        // The first administrative roster, shared with the D1 authority.
        admin_roster: oic_signer::sign_admin_roster(
            oic_signer::admin_roster(files::institution(), files::environment(), admin_keys.iter().map(|(id, key)| (id.clone(), key.verifying_key())).collect(), 2),
            &admin_keys[..2],
        )?,
        // No chain profile yet and no expansion delay: the development
        // topology enrolls records by restarting its signers. Approvers
        // start empty.
        trust_config: oic_signer::sign_signer_trust_config(
            oic_signer::SignerTrustConfig::genesis(
                files::institution(),
                files::environment(),
                oic_signer::SignerGovernance {
                    authority_key_id: files::authority_key_id(),
                    authority_pubkey: authority_key.verifying_key(),
                    approvers: vec![],
                },
                BTreeMap::from([(adapter.manifest().adapter_id, [build_hash].into())]),
                vec![],
                0,
            ),
            &admin_keys[..2],
        )?,
        // Nothing is enrolled yet: `oic-node ceremony` enrolls the chain key
        // at epoch 2 once the signers generated it. No payment records exist.
        material_enrollment: oic_policy_kernel::sign_material_enrollment(
            oic_policy_kernel::material_enrollment(files::institution(), files::environment(), Epoch(1), [], [], [], [], [])?,
            &admin_keys[..2],
        )?,
        skew: 30,
    };

    // Outside every node directory: a node-directory restore cannot roll
    // the signers' ledger marks back with it.
    let witness_dir = out.join("ledger-witness");
    files::private_dir(&witness_dir)?;
    let witness_dir = witness_dir.canonicalize().map_err(|e| OicError::invalid_request(format!("ledger-witness directory: {e}")))?;
    let pin_file = match &options.pkcs11 {
        Some(p) => Some(p.pin_file.canonicalize().map_err(|e| OicError::invalid_request(format!("PKCS#11 PIN file: {e}")))?),
        None => None,
    };
    for index in 0..NODES {
        let dir = out.join(format!("node-{index}"));
        files::private_dir(&dir)?;
        let role = files::role_of(index);
        let ledger_witness = (role == Role::Signer).then(|| witness_dir.join(format!("node-{index}.hwm")));
        // Opt-in: this node's sealing key, generated inside the token.
        let key_protection = match (&options.pkcs11, role) {
            (Some(p), Role::Signer | Role::Authority | Role::Gateway) => {
                let purpose = if role == Role::Signer { "share-sealing" } else { "at-rest" };
                let settings = files::Pkcs11Settings {
                    module: p.module.clone(),
                    token_label: p.token_label.clone(),
                    key_label: format!("oic-dev-node-{index}-{purpose}"),
                    pin_file: pin_file.clone().ok_or_else(|| OicError::internal("PIN file not resolved"))?,
                };
                let config = oic_key_protection_pkcs11::Pkcs11Config::with_pin_file(&settings.module, &settings.token_label, &settings.key_label, &settings.pin_file)?;
                oic_key_protection_pkcs11::Pkcs11KeyProtection::generate(&config)?;
                Some(settings)
            }
            _ => None,
        };
        let tee_attestation = match (&options.tee, role) {
            (Some(tee), Role::Signer) => {
                files::private_dir(&dir.join("tee"))?;
                let root_certificate = match &tee.root_certificate {
                    Some(root) => Some(root.canonicalize().map_err(|e| OicError::invalid_request(format!("attestation root certificate: {e}")))?),
                    None => None,
                };
                Some(files::TeeSettings { document: ATTESTATION_DOCUMENT.into(), root_certificate, max_age_seconds: tee.max_age_seconds })
            }
            _ => None,
        };
        let software_keys = key_protection.is_none();
        files::write_json(
            &dir.join("node.json"),
            &NodeConfig { role, index, provisioned_at: now, development_only: true, ledger_witness, key_protection, tee_attestation, chain: options.chain },
        )?;
        files::write_canonical(&dir.join("roster.bin"), &roster)?;
        files::write_canonical(&dir.join("admins.bin"), &(admins.threshold, admins.credentials.clone()))?;
        files::write_secret(&dir.join("transport.key"), &transport_keys[index].to_bytes())?;
        files::write_secret(&dir.join("net-audit.key"), &net_audit_keys[index].to_bytes())?;
        // Bearer token for the operator node API (`run --operator-listen`).
        files::write_secret(&dir.join("operator.token"), hex::encode(random_secret()).as_bytes())?;
        match files::role_of(index) {
            Role::Signer => {
                if software_keys {
                    files::write_secret(&dir.join("sealing.key"), &sealing[index])?;
                }
                files::write_secret(&dir.join("peer.key"), &peer_keys[index].to_bytes())?;
                files::write_secret(&dir.join("audit.key"), &audit_keys[index].to_bytes())?;
                // Seals the super wallet per-user state at rest.
                if software_keys {
                    oic_at_rest::AtRestKey::create(dir.join("storage.key"))?;
                }
                files::private_dir(&dir.join("keys"))?;
                files::write_canonical(&dir.join("roots.bin"), &roots)?;
            }
            Role::Authority => {
                files::write_secret(&dir.join("authority.key"), &authority_key.to_bytes())?;
                // Seals the authority snapshot (Class C) at rest.
                if software_keys {
                    oic_at_rest::AtRestKey::create(dir.join("storage.key"))?;
                }
            }
            Role::Gateway => {
                // Seals the gateway content store (Class C) at rest.
                if software_keys {
                    oic_at_rest::AtRestKey::create(dir.join("storage.key"))?;
                }
            }
            Role::Witness => {
                files::write_secret(&dir.join("authority.pub"), &authority_key.verifying_key().to_bytes())?;
                files::write_canonical(&dir.join("roster-chain.bin"), &vec![roster.clone()])?;
            }
        }
    }
    // DEVELOPMENT ONLY: keep the admin credential keys beside the topology
    // so the readmit ceremony can sign roster updates. Production admins
    // are people with their own credentials; no such directory may exist.
    let ceremony = out.join("admin-ceremony");
    files::private_dir(&ceremony)?;
    for (n, (_, key)) in admin_keys.iter().enumerate() {
        files::write_secret(&ceremony.join(format!("dev-admin-{}.key", n + 1)), &key.to_bytes())?;
    }
    // The halt issuer's floors: the highest halt sequence `oic-node halt`
    // delivered to each signer, kept outside every node directory so a
    // restored node snapshot cannot lower it. Each signer's `run` reads its
    // floor through `--halt-floor`.
    let floors = out.join("halt-floors");
    files::private_dir(&floors)?;
    for index in 0..SIGNERS {
        files::write_canonical(&floors.join(format!("node-{index}")), &0u64)?;
    }
    // What the witness retains outside the authority's domain: its journal
    // floor and the newest authority checkpoint it recorded, which the
    // authority must reopen against. Seed both at genesis: an empty journal,
    // and the authority's signed checkpoint of its commit-0 state.
    let retained = out.join("witness-retained");
    files::private_dir(&retained)?;
    files::write_canonical(&retained.join("floor"), &oic_service_witness::JournalFloor::EMPTY)?;
    let authority_dir = out.join(format!("node-{AUTHORITY}"));
    let authority = crate::open_authority(
        &authority_dir.join("authority.json"),
        None,
        &admins,
        authority_key.clone(),
        files::at_rest_key(&authority_dir, &files::read_config(&authority_dir)?)?,
    )?;
    files::write_canonical(&retained.join("authority-checkpoint"), &authority.checkpoint()?)?;
    if options.chain == files::Chain::Evm {
        evm_key(out, &roster)?;
    }
    println!("DEVELOPMENT ONLY: provisioned {NODES} node directories under {}", out.display());
    println!("roster hash {}", hash.to_hex());
    Ok(())
}

/// DEVELOPMENT ONLY (not audited; never use with real funds): generate an
/// EVM topology's cggmp24 2-of-3 chain key on this machine, store each
/// signer's sealed share in its `keys/` store as a completed ceremony would,
/// and enroll the key. Each signer's provider comes from its own directory
/// (sealing key or token, identity `peer.key`, durable epoch floor), so the
/// cores load exactly these shares. Every signer's Paillier primes are
/// generated on its own thread (about a minute each).
fn evm_key(out: &Path, roster: &SignedRoster) -> OicResult<()> {
    let dirs: Vec<std::path::PathBuf> = (0..SIGNERS).map(|i| out.join(format!("node-{i}"))).collect();
    let providers = dirs
        .iter()
        .map(|dir| crate::corerun::ecdsa_provider(dir, &files::read_config(dir)?, roster))
        .collect::<OicResult<Vec<_>>>()?;
    let primes: Vec<Primes> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..SIGNERS).map(|_| s.spawn(|| Primes::generate(&mut OsRng))).collect();
        handles.into_iter().map(|h| h.join().map_err(|_| OicError::internal("prime generation thread panicked"))).collect::<OicResult<Vec<_>>>()
    })?;
    let result = oic_crypto_provider_cggmp24_secp256k1::run_dkg(
        &providers.iter().collect::<Vec<_>>(),
        &oic_crypto_provider::KeygenCeremony {
            key_id: files::key_id(),
            key_epoch: crate::ceremony::chain_key_epoch(roster)?,
            institution_id: files::institution(),
            environment_id: files::environment(),
            participants: (0..SIGNERS).map(files::participant).collect(),
            threshold: 2,
            networks: vec![NetworkId::unchecked("dev-reference")],
            recovery_profile: "development-only".into(),
        },
        primes,
    )?;
    for (dir, (participant, sealed)) in dirs.iter().zip(&result.sealed_shares) {
        if *participant != files::participant(files::read_config(dir)?.index) {
            return Err(OicError::internal("key ceremony shares are out of order"));
        }
        let (descriptor_path, share_path) = oic_service_signer_core::ceremony_key_paths(&dir.join("keys"), &result.descriptor.key_id, result.descriptor.key_epoch);
        files::private_dir(descriptor_path.parent().ok_or_else(|| OicError::internal("key path has no directory"))?)?;
        files::write_secret(&share_path, sealed.as_slice())?;
        // The descriptor last: a key directory without it is an interrupted write.
        files::write_canonical(&descriptor_path, &result.descriptor)?;
    }
    crate::ceremony::enroll(out, &result.descriptor)?;
    println!("DEVELOPMENT ONLY: generated the cggmp24 EVM chain key; group key {}", oic_signer::public_key_hash(&result.descriptor.public_key)?.to_hex());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use oic_signer::{InMemoryGenerationStore, Signer, SignerIdentity};
    use std::sync::Arc;

    fn provisioned() -> tempfile::TempDir {
        let out = tempfile::tempdir().unwrap();
        let addresses: Vec<_> = (0..NODES).map(|i| SocketAddr::from(([127, 0, 0, 1], 20000 + i as u16))).collect();
        provision(out.path(), &addresses, UnixSeconds(1_000), &ProvisionOptions::default()).unwrap();
        out
    }

    fn open(roots: ProvisionedRoots) -> Result<(), ErrorCode> {
        Signer::open(
            SignerIdentity {
                participant_id: files::participant(0),
                institution_id: files::institution(),
                environment_id: files::environment(),
            },
            roots.into_roots(),
            BTreeMap::new(),
            Arc::new(FrostEd25519Provider::with_os_rng(files::participant(0), [0; 32]).unwrap()),
            Arc::new(oic_one_time_state_ledger::InMemoryLedger::new()),
            Arc::new(InMemoryGenerationStore::new()),
        )
        .map(|_| ())
        .map_err(|e| e.code)
    }

    /// Provisioning enrolls no chain key (it is generated over the network),
    /// grants signers `mpc.ceremony`, and `ceremony::enroll` later enrolls the
    /// generated key one epoch higher, under the provisioned admin quorum.
    #[test]
    fn provisioned_roots_enroll_the_networked_key_only_after_the_ceremony() {
        let out = provisioned();
        let roster: SignedRoster = files::read_canonical(&out.path().join("node-0"), "roster.bin").unwrap();
        assert!(roster.allows(21, &files::node_id(0), &files::node_id(1)));
        assert!(!roster.allows(21, &files::node_id(0), &files::node_id(GATEWAY)));
        assert_eq!(crate::ceremony::chain_key_epoch(&roster).unwrap(), Epoch(1));
        for index in 0..SIGNERS {
            let dir = out.path().join(format!("node-{index}"));
            assert!(!dir.join("descriptor.bin").exists() && !dir.join("share.sealed").exists());
            assert_eq!(std::fs::read_dir(dir.join("keys")).unwrap().count(), 0);
            let provisioned: ProvisionedRoots = files::read_canonical(&dir, "roots.bin").unwrap();
            let enrollment = provisioned.material_enrollment;
            assert_eq!(enrollment.enrollment_epoch, Epoch(1));
            assert!(enrollment.keys.is_empty() && enrollment.assets.is_empty() && enrollment.wallets.is_empty() && enrollment.vaults.is_empty());
        }
        // A real descriptor, as a ceremony would return it.
        let providers: Vec<_> = (0..SIGNERS).map(|i| FrostEd25519Provider::with_os_rng(files::participant(i), [i as u8; 32]).unwrap()).collect();
        let ceremony = oic_crypto_provider::KeygenCeremony {
            key_id: files::key_id(),
            key_epoch: Epoch(1),
            institution_id: files::institution(),
            environment_id: files::environment(),
            participants: (0..SIGNERS).map(files::participant).collect(),
            threshold: 2,
            networks: vec![NetworkId::unchecked("dev-reference")],
            recovery_profile: "development-only".into(),
        };
        let descriptor = oic_crypto_provider_frost_ed25519::run_dkg(&providers.iter().collect::<Vec<_>>(), &ceremony).unwrap().descriptor;
        crate::ceremony::enroll(out.path(), &descriptor).unwrap();
        for index in 0..SIGNERS {
            let dir = out.path().join(format!("node-{index}"));
            let enrolled: ProvisionedRoots = files::read_canonical(&dir, "roots.bin").unwrap();
            let enrollment = enrolled.material_enrollment.clone();
            assert_eq!(enrollment.enrollment_epoch, Epoch(2));
            assert_eq!(enrollment.keys, [oic_policy_kernel::key_descriptor_hash(&descriptor).unwrap()].into());
            let roster = &enrolled.admin_roster;
            oic_policy_kernel::verify_material_enrollment_admin_signatures(&enrollment, &roster.admin_keys, roster.admin_quorum).unwrap();
        }
        assert_eq!(open(files::read_canonical(&out.path().join("node-0"), "roots.bin").unwrap()), Ok(()));
    }

    #[test]
    fn provisioned_enrollment_is_checked_by_signer_open() {
        let out = provisioned();
        let dir = out.path().join("node-0");
        let roots = || files::read_canonical::<ProvisionedRoots>(&dir, "roots.bin").unwrap();
        assert_eq!(open(roots()), Ok(()));

        let mut unsigned = roots();
        unsigned.material_enrollment.administrative_signatures.clear();
        assert_eq!(open(unsigned), Err(ErrorCode::InvalidSignature));

        let mut below_quorum = roots();
        below_quorum.material_enrollment.administrative_signatures.truncate(1);
        assert_eq!(open(below_quorum), Err(ErrorCode::InvalidSignature));

        let mut tampered = roots();
        tampered.material_enrollment.assets.insert(Hash32([0xaa; 32]));
        assert_eq!(open(tampered), Err(ErrorCode::InvalidSignature));

        let admin_dir = out.path().join("admin-ceremony");
        let admins: Vec<_> = (1..=2)
            .map(|i| {
                (
                    CredentialId::unchecked(format!("dev-admin-{i}")),
                    SigningKey::from_bytes(&files::read_key32(&admin_dir, &format!("dev-admin-{i}.key")).unwrap()),
                )
            })
            .collect();
        for foreign_institution in [true, false] {
            let mut foreign = roots();
            if foreign_institution {
                foreign.material_enrollment.institution_id = InstitutionId::unchecked("other-institution");
            } else {
                foreign.material_enrollment.environment_id = EnvironmentId::unchecked("other-environment");
            }
            foreign.material_enrollment = oic_policy_kernel::sign_material_enrollment(foreign.material_enrollment, &admins).unwrap();
            assert_eq!(open(foreign), Err(ErrorCode::InvalidRequest));
        }
    }

    /// Audit 0003-05 (RFC 0003 §6.2, §12): provision adds a secondary witness
    /// that may only receive channel 30 from the authority, seeds the retained
    /// authority checkpoint the authority's first open accepts, and the
    /// witness's trust follows the roster chain across a readmit. An
    /// authority store rolled back below the retained checkpoint is refused.
    #[test]
    fn provisioned_witness_retains_the_checkpoint_the_authority_reopens_against() {
        let out = provisioned();
        let base = out.path();
        let witness_dir = base.join(format!("node-{WITNESS}"));
        let roster: SignedRoster = files::read_canonical(&witness_dir, "roster.bin").unwrap();
        let witness = roster.node(&files::node_id(WITNESS)).unwrap();
        assert_eq!((witness.roles.as_slice(), witness.peer_class), ([oic_membership::Role::Witness].as_slice(), PeerClass::Secondary));
        assert!(roster.allows(30, &files::node_id(AUTHORITY), &files::node_id(WITNESS)));
        assert!(!roster.allows(30, &files::node_id(GATEWAY), &files::node_id(WITNESS)));
        assert!(!roster.allows(20, &files::node_id(0), &files::node_id(WITNESS)));

        let (threshold, credentials) = files::read_canonical(&witness_dir, "admins.bin").unwrap();
        let admins = AdminTrust { threshold, credentials };
        let retained = base.join("witness-retained");
        let seeded: oic_authorization_state::SignedCheckpoint = files::read_canonical(&retained, "authority-checkpoint").unwrap();
        assert_eq!(files::read_canonical::<oic_service_witness::JournalFloor>(&retained, "floor").unwrap(), oic_service_witness::JournalFloor::EMPTY);
        let authority_dir = base.join(format!("node-{AUTHORITY}"));
        let key = || SigningKey::from_bytes(&files::read_key32(&authority_dir, "authority.key").unwrap());
        let storage = || oic_at_rest::AtRestKey::load(authority_dir.join("storage.key")).unwrap();
        let store = authority_dir.join("authority.json");
        let stale = std::fs::read(&store).unwrap();
        let stale_hwm = std::fs::read(authority_dir.join("authority.json.hwm")).unwrap();
        let reopened = crate::open_authority(&store, Some(&seeded), &admins, key(), storage()).unwrap().checkpoint().unwrap();
        assert!(reopened.body.commit_sequence > seeded.body.commit_sequence);
        // The witness retained the newer checkpoint; restoring the whole store
        // to its provisioned bytes is now refused.
        std::fs::write(&store, &stale).unwrap();
        std::fs::write(authority_dir.join("authority.json.hwm"), &stale_hwm).unwrap();
        let refused = crate::open_authority(&store, Some(&reopened), &admins, key(), storage()).err().unwrap();
        assert_eq!(refused.code, ErrorCode::RecoveryRequired);

        let now = UnixSeconds(1_000);
        crate::witness_trust(&witness_dir, &roster, &admins, now).unwrap();
        crate::readmit::readmit(base, UnixSeconds(1_001)).unwrap();
        let next: SignedRoster = files::read_canonical(&witness_dir, "roster.bin").unwrap();
        let trust = crate::witness_trust(&witness_dir, &next, &admins, UnixSeconds(1_001)).unwrap();
        assert_eq!(trust.rosters.len(), 2, "the witness appends the readmitted epoch to its chain");
        // A witness that skipped an epoch refuses to start, and an unsigned
        // next epoch is refused without being added to the chain.
        let mut skipped = next.clone();
        skipped.body.roster_epoch += 2;
        assert_eq!(crate::witness_trust(&witness_dir, &skipped, &admins, UnixSeconds(1_001)).err().unwrap().code, ErrorCode::RosterMismatch);
        let mut forged = next.clone();
        forged.body.roster_epoch += 1;
        assert!(crate::witness_trust(&witness_dir, &forged, &admins, UnixSeconds(1_001)).is_err());
        assert_eq!(files::read_canonical::<Vec<SignedRoster>>(&witness_dir, "roster-chain.bin").unwrap().len(), 2);
    }
}
