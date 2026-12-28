//! How to bump the fee of a stuck Bitcoin payment (BIP-125 replace-by-fee)
//! with a cggmp24 threshold key, against the simulator and live on signet
//! or testnet4 through the Esplora client.
//!
//! The wallet key is a 2-of-3 cggmp24 key from a seeded key ceremony, so
//! its address is the same on every run: fund it once, then run the live
//! test. Each live run spends one confirmed output and pays the payment
//! back to a second key of this file.
//!
//! Not audited; never use with real funds.
//!
//! The offline test runs the whole path against the Bitcoin simulator
//! with a real authority: the original is released and submitted, the same
//! operation over a different input set is refused at release, and the fee
//! bump over the same inputs is released, accepted by the mempool's BIP-125
//! check, and confirmed, which invalidates the original.
//!
//! The live test pays a stuck 1 sat/vB transaction from the threshold
//! wallet, then replaces it with a higher-fee version over the same inputs
//! and checks that the network's mempool now spends the input with the
//! replacement.
//!
//! Verify: `cargo test -p oic-service-chain-rpc --test bitcoin_fee_bump`
//! runs the offline test; `OIC_BTC_FEE_BUMP_NETWORK=signet` (or
//! `testnet4`) with `-- --ignored --nocapture
//! bitcoin_live_fee_bump_replacement_accepted_with_txids` runs the live
//! replacement and prints both txids.

use ed25519_dalek::Signer;
use oic_adapter_api::*;
use oic_adapter_bitcoin::address::{script_to_address, AddressNetwork};
use oic_adapter_bitcoin::evidence::{utxo_key, KEY_FEE_RATE};
use oic_adapter_bitcoin::psbt::Psbt;
use oic_adapter_bitcoin::tx::{txid_display, OutPoint};
use oic_adapter_bitcoin::{BitcoinAdapter, SCHEME};
use oic_authorization_state::*;
use oic_chain_simulator::bitcoin::{self as sim, BitcoinEvidenceQuery, BitcoinSimConfig, BitcoinSimulator};
use oic_chain_simulator::SimClock;
use oic_crypto_provider::*;
use oic_crypto_provider_cggmp24_secp256k1::{run_dkg, Cggmp24Secp256k1Provider, Primes};
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
use oic_policy_kernel::{intent_hash, policy_hash, Decision};
use oic_service_broadcaster::{ChainClient, Commitment};
use oic_service_chain_rpc::bitcoin::{BitcoinNetwork, BitcoinRpcClient, BitcoinRpcConfig};
use rand::rngs::StdRng;
use rand::SeedableRng;
use std::collections::VecDeque;
use std::sync::Arc;

const NAMES: [&str; 3] = ["btc-signer-a", "btc-signer-b", "btc-signer-c"];
const KEY_ID: &str = "btc-fee-bump-key";

/// One instance per participant; seeds fix the key ceremony's output.
fn provider(i: usize) -> Cggmp24Secp256k1Provider {
    let p = Cggmp24Secp256k1Provider::for_scheme(SCHEME, ParticipantId::unchecked(NAMES[i]), [0x60 + i as u8; 32], Box::new(StdRng::seed_from_u64(4_200 + i as u64)))
        .unwrap();
    p.set_identity_key([0x70 + i as u8; 32]);
    p
}

/// The 2-of-3 Bitcoin (sha256d) threshold key every test here signs with:
/// three instances with their shares installed, and the key descriptor.
fn threshold_key() -> (Vec<Cggmp24Secp256k1Provider>, KeyDescriptor) {
    let ps: Vec<_> = (0..3).map(provider).collect();
    let refs: Vec<&Cggmp24Secp256k1Provider> = ps.iter().collect();
    for a in &refs {
        for b in refs.iter().filter(|b| b.participant() != a.participant()) {
            a.set_peer_identity(b.participant(), b.identity_public_key().unwrap()).unwrap();
        }
    }
    let primes: Vec<Primes> = serde_json::from_str(include_str!("../../../crates/crypto-provider-cggmp24-secp256k1/tests/fixtures/primes-128.json")).unwrap();
    let ceremony = KeygenCeremony {
        key_id: KeyId::unchecked(KEY_ID),
        key_epoch: Epoch(1),
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("dev"),
        participants: NAMES.iter().map(|n| ParticipantId::unchecked(*n)).collect(),
        threshold: 2,
        networks: ["bitcoin-regtest", "bitcoin-signet", "bitcoin-testnet4"].into_iter().map(NetworkId::unchecked).collect(),
        recovery_profile: "dkg".into(),
    };
    let dkg = run_dkg(&refs, &ceremony, primes).expect("key ceremony");
    (ps, dkg.descriptor)
}

/// Sign every payload of `candidate` with signers `a` and `b` (one cggmp24
/// session per input) and return 64-byte `r || s` signatures in order.
fn threshold_sign(ps: &[Cggmp24Secp256k1Provider], candidate: &Candidate, tag: &str) -> Vec<SignatureBytes> {
    let signers = [&ps[0], &ps[1]];
    let set: Vec<ParticipantId> = signers.iter().map(|p| p.participant().clone()).collect();
    let ledgers = [InMemoryLedger::new(), InMemoryLedger::new()];
    candidate
        .signing_payloads
        .iter()
        .map(|payload| {
            let session = SigningSessionId::unchecked(format!("{tag}-{}", payload.payload_index));
            let mut queue = VecDeque::new();
            let mut shares = Vec::new();
            for (i, p) in signers.iter().enumerate() {
                if let ProtocolStep::Send(m) = p.start_signing_session(&session, &payload.required_key_id, payload, &set, &ledgers[i], Epoch(1)).unwrap() {
                    queue.extend(m);
                }
            }
            while let Some(m) = queue.pop_front() {
                for (i, p) in signers.iter().enumerate().filter(|(_, p)| *p.participant() != m.from && m.to.as_ref().is_none_or(|t| t == p.participant())) {
                    match p.advance_protocol(&session, &m, &ledgers[i]).unwrap() {
                        ProtocolStep::Send(out) => queue.extend(out),
                        ProtocolStep::Share(s) => shares.push((p.participant().clone(), s)),
                        ProtocolStep::Aborted(r) => panic!("session aborted: {r}"),
                        _ => {}
                    }
                }
            }
            let sig = signers[0].aggregate(&session, &shares).unwrap();
            SignatureBytes { scheme: SCHEME, bytes: Bytes(sig.bytes.as_slice()[..64].to_vec()) }
        })
        .collect()
}

#[test]
#[ignore = "prints the live test's funding address"]
fn bitcoin_fee_bump_funding_address() {
    let (_, key) = threshold_key();
    let (script, _) = BitcoinAdapter.derive_address(&key.public_key).unwrap();
    println!("fund: {}", script_to_address(script.as_slice(), AddressNetwork::Testnet).unwrap());
}

/// Registry objects for one payment of `amount` sats from the threshold
/// wallet to `dest` on `profile`'s network.
struct Payment {
    profile: ChainProfile,
    key: KeyDescriptor,
    wallet: ChainWallet,
    asset: Asset,
    destination: CounterpartyDestination,
    intent: Intent,
}

impl Payment {
    fn new(profile: ChainProfile, mut key: KeyDescriptor, dest: Vec<u8>, amount: u64, max_fee: u64) -> Payment {
        if !key.networks.contains(&profile.network_id) {
            key.networks.push(profile.network_id.clone());
        }
        let (address, display) = BitcoinAdapter.derive_address(&key.public_key).unwrap();
        let wallet = ChainWallet {
            chain_wallet_id: ChainWalletId::unchecked("btc-threshold-wallet"),
            vault_id: vault(),
            chain_profile_id: profile.chain_profile_id.clone(),
            network_id: profile.network_id.clone(),
            key_id: key.key_id.clone(),
            key_epoch: key.key_epoch,
            address,
            address_display: display,
            active: true,
        };
        let asset = Asset {
            asset_id: AssetId::unchecked(format!("{}-btc", profile.network_id)),
            network_id: profile.network_id.clone(),
            asset: AssetKind::Native,
            decimals: 8,
            symbol: "BTC".into(),
            behavior: AssetBehaviorProfile::Standard,
        };
        let destination = CounterpartyDestination {
            destination_id: DestinationId::unchecked("btc-dest"),
            version: 1,
            network_id: profile.network_id.clone(),
            address: Bytes(dest),
            address_display: "dest".into(),
            display_name: "Counterparty".into(),
            allowed_assets: vec![],
            verification_evidence: "test".into(),
            activation_epoch: Epoch(1),
            administrative_signatures: vec![],
        };
        let intent = Intent {
            schema_version: 1,
            intent_id: IntentId::unchecked("intent-fee-bump"),
            institution_id: inst(),
            environment_id: env(),
            vault_id: vault(),
            chain_wallet_id: wallet.chain_wallet_id.clone(),
            chain_profile_id: profile.chain_profile_id.clone(),
            operation: IntentOperation::AssetTransfer {
                asset_id: asset.asset_id.clone(),
                amount_base_units: Amount(amount as u128),
                destination_id: destination.destination_id.clone(),
                destination_version: destination.version,
            },
            constraints: IntentConstraints { max_network_fee_base_units: Amount(max_fee as u128), approval_mode: ApprovalMode::ExactCandidate, maximum_successful_payments: 1 },
            purpose: OperationPurpose::Settlement,
            external_reference: "fee-bump".into(),
            proposer_credential_id: CredentialId::unchecked("cred"),
            created_at: UnixSeconds(1),
        };
        Payment { profile, key, wallet, asset, destination, intent }
    }

    fn family(&self) -> OperationFamilyId {
        family_id_for(&self.intent.intent_id).unwrap()
    }

    fn ctx(&self, evidence: EvidenceBundle, revision: u32, built_at: UnixSeconds) -> BuildContext {
        BuildContext {
            intent: self.intent.clone(),
            wallet: self.wallet.clone(),
            key: self.key.clone(),
            asset: self.asset.clone(),
            destination: self.destination.clone(),
            profile: self.profile.clone(),
            evidence,
            candidate_id: CandidateId::unchecked(format!("fee-bump-r{revision}")),
            candidate_revision: revision,
            operation_family_id: self.family(),
            built_at,
        }
    }

    fn verify(&self, c: &Candidate, evidence: &EvidenceBundle) -> OicResult<VerifiedOperation> {
        let vctx = VerifyContext { profile: &self.profile, wallet: &self.wallet, key: &self.key, asset: &self.asset, destination: &self.destination, evidence };
        BitcoinAdapter.verify_candidate(c, &AuthorizationTarget::Intent(&self.intent), &vctx)
    }

    /// Threshold-sign, assemble and check the signed transaction.
    fn sign(&self, ps: &[Cggmp24Secp256k1Provider], c: &Candidate) -> SignedTransaction {
        let sigs = threshold_sign(ps, c, c.candidate_id.as_str());
        let signed = BitcoinAdapter.assemble_signed_transaction(c, &self.key, &sigs).unwrap();
        BitcoinAdapter.verify_signed_transaction(&signed, c, &self.key).unwrap();
        signed
    }
}

fn inputs_of(c: &Candidate) -> Vec<OutPoint> {
    Psbt::decode_canonical(c.native_unsigned_bytes.as_slice()).unwrap().tx.inputs.iter().map(|i| i.prevout).collect()
}

// ---------------------------------------------------------------------------
// Authority
// ---------------------------------------------------------------------------

const DAY: u64 = 86_400;

fn inst() -> InstitutionId {
    InstitutionId::unchecked("inst")
}
fn env() -> EnvironmentId {
    EnvironmentId::unchecked("dev")
}
fn vault() -> VaultId {
    VaultId::unchecked("vault-1")
}

struct SimTime(SimClock);

impl Clock for SimTime {
    fn now(&self) -> UnixSeconds {
        self.0.now()
    }
}

fn admin(n: u8) -> (CredentialId, ed25519_dalek::SigningKey) {
    (CredentialId::unchecked(format!("admin-{n}")), ed25519_dalek::SigningKey::from_bytes(&[n; 32]))
}

fn rule() -> PolicyRule {
    PolicyRule {
        rule_id: "r-all".into(),
        vaults: vec![vault()],
        assets: vec![],
        destinations: vec![],
        purposes: vec![],
        max_amount_per_operation: Amount(u128::MAX / 4),
        max_native_fee_per_operation: Amount(u128::MAX / 4),
        rolling_limits: vec![ExposureLimit { window_seconds: DAY, max_outflow_base_units: Amount(u128::MAX / 4) }],
        required_approvals: 0,
        approval_roles: vec![ApprovalRole::Automated],
        exclude_proposer: true,
        operating_window: None,
        vault_tiers: vec![],
        rolling_native_fee_limits: vec![],
        allowed_authenticator_aaguids: vec![],
        approval_tiers: vec![],
        cosigner: None,
    }
}

/// A real authority with an administratively signed policy.
fn authority(clock: &SimClock) -> Authority<InMemoryAuthorityStore> {
    let config = AuthorityConfig {
        institution_id: inst(),
        environment_id: env(),
        authority_key_id: KeyId::unchecked("authority-key"),
        admin_keys: (1..=2).map(admin).map(|(c, k)| (c, k.verifying_key().into())).collect(),
        admin_quorum: 2,
        freeze_responders: vec![],
        release_receipt_ttl_seconds: 60,
        max_clock_skew_seconds: 30,
    };
    let auth = Authority::open(Arc::new(InMemoryAuthorityStore::new()), 0, config, ed25519_dalek::SigningKey::from_bytes(&[42; 32]), Arc::new(SimTime(clock.clone()))).unwrap();
    let mut b = PolicyBundle {
        policy_id: PolicyId::unchecked("pol-1"),
        policy_epoch: Epoch(1),
        institution_id: inst(),
        environment_id: env(),
        rules: vec![rule()],
        denied_destinations: vec![],
        denied_assets: vec![],
        max_evidence_age_seconds: 120,
        allowlist_version: 1,
        activation_epoch: Epoch(1),
        privilege_expansion_delay_seconds: 0,
        administrative_signatures: vec![],
        screening: vec![],
    };
    let h = policy_hash(&b).unwrap();
    b.administrative_signatures = [1u8, 2]
        .iter()
        .map(|n| {
            let (id, k) = admin(*n);
            CredentialSignature { credential_id: id, signature: SignatureBytes { scheme: SchemeId::Ed25519Pure, bytes: Bytes(k.sign(&h.0).to_bytes().to_vec()) } }
        })
        .collect();
    auth.set_policy(&b).unwrap();
    auth
}

/// Reserve and release `candidate`: from here on its signature may exist.
fn reserve_and_release(auth: &Authority<InMemoryAuthorityStore>, clock: &SimClock, intent_id: &IntentId, candidate: &Candidate, claims: &ResourceClaims) -> OicResult<ReservationId> {
    let (epoch, hash) = auth.current_policy()?;
    let envelope = oic_canonical_encoding::sha256(candidate.candidate_id.as_str().as_bytes());
    let session = SigningSessionId::unchecked(format!("sess-{}", candidate.candidate_id));
    let limits = claims.asset_outflows.iter().map(|o| (o.asset_id.clone(), rule().rolling_limits[0].clone())).collect();
    let (res, _) = auth.reserve(ReserveRequest {
        family_id: candidate.operation_family_id.clone(),
        candidate_id: candidate.candidate_id.clone(),
        candidate_revision: candidate.candidate_revision,
        vault_id: vault(),
        intent_id: intent_id.clone(),
        policy_epoch: epoch,
        policy_hash: hash,
        claims: claims.clone(),
        grants: vec![],
        envelope_body_hash: envelope,
        signer_session_id: session.clone(),
        issuance_deadline: UnixSeconds(clock.now().0 + 600),
        policy_decision: Decision::Allow { rule_id: "r-all".into() },
        exposure_limits: limits,
    })?;
    auth.release(ReleaseRequest {
        reservation_id: res.reservation_id.clone(),
        reservation_version: res.reservation_version,
        envelope_body_hash: envelope,
        signer_session_id: session,
        expected_policy_epoch: epoch,
        freshness: FreshnessContext { now: clock.now() },
    })?;
    Ok(res.reservation_id)
}

fn dest_script() -> Vec<u8> {
    sim::script_of(&k256::ecdsa::SigningKey::from_bytes(&[0x5c; 32].into()).unwrap())
}

// ---------------------------------------------------------------------------
// Offline: simulator + authority
// ---------------------------------------------------------------------------

/// The owner's ruling end to end: a fee bump of the same operation over
/// the same inputs is released and accepted (BIP-125), the same operation
/// over a different input set is refused, and the bump confirming
/// invalidates the original.
#[test]
fn bitcoin_threshold_rbf_replacement_accepted_with_txids_and_a_different_input_set_refused() {
    let (ps, key) = threshold_key();
    let clock = SimClock::default();
    let chain = Arc::new(BitcoinSimulator::new(BitcoinSimConfig::with_seed([0x2b; 32]), clock.clone()).unwrap());
    let wallet_script = BitcoinAdapter.derive_address(&key.public_key).unwrap().0 .0;
    chain.fund(&wallet_script, 400_000).unwrap();
    chain.fund(&wallet_script, 300_000).unwrap();
    chain.mine().unwrap();
    let pay = Payment::new(chain.profile(), key, dest_script(), 150_000, 20_000);
    let auth = authority(&clock);
    let reg = auth
        .register_intent(&pay.intent, intent_hash(&pay.intent).unwrap(), IdempotencyKey { institution_id: inst(), route: "POST /v1/intents".into(), key: "fee-bump".into() })
        .unwrap();
    assert_eq!(reg.operation_family_id, pay.family());

    // Revision 1 at the minimum relay rate (1 sat/vB): released, signed, in the mempool.
    let mut ev = chain.evidence(&BitcoinEvidenceQuery::latest().script(&wallet_script)).unwrap();
    ev.items.insert(KEY_FEE_RATE.into(), Bytes(1u64.to_be_bytes().to_vec()));
    let original = BitcoinAdapter.build_candidate(&pay.ctx(ev.clone(), 1, clock.now())).unwrap();
    let op1 = pay.verify(&original, &ev).unwrap();
    reserve_and_release(&auth, &clock, &reg.intent_id, &original, &op1.claims).unwrap();
    let signed1 = pay.sign(&ps, &original);
    let tx1 = chain.submit(signed1.signed_bytes.as_slice()).unwrap();

    // The same operation over a different input set (the other UTXO) is refused at release.
    let mut other_ev = ev.clone();
    other_ev.items.remove(&utxo_key(&inputs_of(&original)[0]));
    let other = BitcoinAdapter.build_candidate(&pay.ctx(other_ev.clone(), 2, clock.now())).unwrap();
    assert_ne!(inputs_of(&other), inputs_of(&original));
    let op_other = pay.verify(&other, &other_ev).unwrap();
    let e = reserve_and_release(&auth, &clock, &reg.intent_id, &other, &op_other.claims).unwrap_err();
    assert_eq!(e.code, ErrorCode::IssuanceUncertain, "{}", e.detail);

    // Revision 3: the fee bump over the same inputs, released while revision 1 may be issued.
    let ev = chain.evidence(&BitcoinEvidenceQuery::latest().script(&wallet_script)).unwrap();
    let bump = BitcoinAdapter.build_fee_replacement(&pay.ctx(ev.clone(), 3, clock.now()), &original).unwrap();
    assert_eq!(inputs_of(&bump), inputs_of(&original));
    let op3 = pay.verify(&bump, &ev).unwrap();
    assert!(op3.decoded.max_native_fee() > op1.decoded.max_native_fee());
    let rid3 = reserve_and_release(&auth, &clock, &reg.intent_id, &bump, &op3.claims).unwrap();
    let tx3 = chain.submit(pay.sign(&ps, &bump).signed_bytes.as_slice()).unwrap();
    assert_ne!(tx1, tx3);
    assert_eq!(chain.mempool(), vec![tx3.clone()], "the mempool took the replacement and dropped the original");
    // The original cannot come back: it pays less than what replaced it.
    let again = chain.submit(signed1.signed_bytes.as_slice()).unwrap_err();
    assert_eq!(again.code, ErrorCode::ResourceConflict);

    // The bump confirms at depth; the original is definitively invalid at the authority.
    chain.mine_blocks(chain.config().finality_depth).unwrap();
    let client = oic_service_broadcaster::BitcoinSimulatorClient::new(chain.clone());
    let obs_ev = client.evidence_for_tx(&client.sources()[0], &tx3, Commitment::Latest).unwrap();
    let obs = BitcoinAdapter.observe(&tx3, &pay.profile, &obs_ev).unwrap();
    assert!(matches!(obs, ChainObservation::Finalized { .. }), "{obs:?}");
    auth.record_observation(&pay.family(), &bump.candidate_id, obs).unwrap();
    let rid1 = reservation_id_for(&pay.family(), &original.candidate_id, 1).unwrap();
    assert!(matches!(auth.reservation(&rid1).unwrap().state, ReservationState::Invalidated { issuance_id: Some(_) }));
    assert!(matches!(auth.reservation(&rid3).unwrap().state, ReservationState::Settled { success: true, .. }));
    println!("simulator: original {tx1}, replacement {tx3}");
}

// ---------------------------------------------------------------------------
// Live: signet or testnet4
// ---------------------------------------------------------------------------

fn wall_clock() -> UnixSeconds {
    UnixSeconds(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs())
}

fn esplora(network: BitcoinNetwork, path: &str) -> serde_json::Value {
    let url = format!("{}{path}", network.public_url());
    for _ in 0..5 {
        if let Ok(r) = reqwest::blocking::get(&url) {
            if r.status().is_success() {
                let body = r.text().unwrap();
                return serde_json::from_str(&body).unwrap_or(serde_json::Value::String(body));
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(3));
    }
    panic!("GET {url} kept failing");
}

/// A 1 sat/vB payment from the funded threshold wallet, then its BIP-125
/// replacement over the same inputs; checks that the network's mempool
/// spends the first input with the replacement. Prints both txids.
#[test]
#[ignore = "spends from the funded threshold wallet on public signet or testnet4"]
fn bitcoin_live_fee_bump_replacement_accepted_with_txids() {
    let network = match std::env::var("OIC_BTC_FEE_BUMP_NETWORK").as_deref() {
        Ok("testnet4") => BitcoinNetwork::Testnet4,
        _ => BitcoinNetwork::Signet,
    };
    let client = BitcoinRpcClient::connect(BitcoinRpcConfig::public(network)).unwrap();
    let (ps, key) = threshold_key();
    let wallet_script = BitcoinAdapter.derive_address(&key.public_key).unwrap().0 .0;
    let address = script_to_address(&wallet_script, AddressNetwork::Testnet).unwrap();
    let pay = Payment::new(client.profile(), key, dest_script(), 5_000, 50_000);

    let mut ev = client.build_evidence(std::slice::from_ref(&wallet_script), Commitment::Latest).unwrap();
    assert!(ev.items.keys().any(|k| k.starts_with("utxo:")), "fund {address} on {} and wait for a confirmation", network.network_id());
    ev.items.insert(KEY_FEE_RATE.into(), Bytes(1u64.to_be_bytes().to_vec()));
    // The edited fee rate is no longer covered by the client's attestation.
    let ev = client.attest(ev).unwrap();
    let original = BitcoinAdapter.build_candidate(&pay.ctx(ev, 1, wall_clock())).unwrap();
    let tx1 = client.submit(&pay.sign(&ps, &original)).unwrap();
    println!("original:    {tx1} (1 sat/vB)");

    std::thread::sleep(std::time::Duration::from_secs(5));
    let ev = client.fee_bump_evidence(std::slice::from_ref(&wallet_script), &inputs_of(&original), Commitment::Latest).unwrap();
    let bump = BitcoinAdapter.build_fee_replacement(&pay.ctx(ev.clone(), 2, wall_clock()), &original).unwrap();
    assert_eq!(inputs_of(&bump), inputs_of(&original));
    let fees = (pay.verify(&original, &ev).unwrap().decoded.max_native_fee(), pay.verify(&bump, &ev).unwrap().decoded.max_native_fee());
    let tx2 = client.submit(&pay.sign(&ps, &bump)).unwrap();
    println!("replacement: {tx2} (fee {} -> {} sats)", fees.0, fees.1);
    assert_ne!(tx1, tx2);

    std::thread::sleep(std::time::Duration::from_secs(5));
    let first = inputs_of(&bump)[0];
    let spend = esplora(network, &format!("/tx/{}/outspend/{}", txid_display(&first.txid), first.vout));
    assert_eq!(spend["txid"].as_str(), Some(tx2.as_str()), "the network's mempool spends the input with the replacement: {spend}");
    println!("https://mempool.space/{}/tx/{tx2}", if network == BitcoinNetwork::Signet { "signet" } else { "testnet4" });
}
