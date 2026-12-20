//! Shared fixtures for the co-sign tests: a reservation source, a ledger
//! that counts writes, validator links that fail, and registry objects.
//! Not audited; never use with real funds.
#![allow(dead_code)]

use oic_adapter_api::ChainProfile;
use oic_cosign::*;
use oic_crypto_provider::*;
use oic_domain_types::*;
use oic_one_time_state_ledger::InMemoryLedger;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const OBSERVED_AT: u64 = 1_700_000_000;
pub const AMOUNT: u128 = 1_000_000;
/// ETO heights: reserved at 90, durable at 100, head at 104, expiring at 200.
pub const RESERVED_AT: u64 = 90;
pub const HEIGHTS: EtoHeights = EtoHeights { durable: 100, head: 104 };
pub const EXPIRY: u64 = 200;

pub fn pid(s: &str) -> ParticipantId {
    ParticipantId::unchecked(s)
}

pub fn op(s: &str) -> OperationFamilyId {
    OperationFamilyId::unchecked(s)
}

/// A validator's view of ETO: one reservation per operation id.
#[derive(Default)]
pub struct Reservations(pub std::sync::Mutex<Vec<FinalizedReservation>>);

impl Reservations {
    pub fn of(list: &[&FinalizedReservation]) -> Reservations {
        Reservations(std::sync::Mutex::new(list.iter().map(|r| (*r).clone()).collect()))
    }
    pub fn put(&self, r: &FinalizedReservation) {
        self.0.lock().unwrap().push(r.clone());
    }
}

impl ReservationSource for Reservations {
    fn finalized(&self, wallet: &RootId, operation: &OperationFamilyId) -> OicResult<Option<FinalizedReservation>> {
        Ok(self.0.lock().unwrap().iter().find(|r| r.expectation.wallet == *wallet && r.expectation.operation == *operation).cloned())
    }
}

/// A source that answers every lookup with the same reservation, whatever
/// it names: it stands in for a source whose record disagrees.
pub struct Always(pub FinalizedReservation);

impl ReservationSource for Always {
    fn finalized(&self, _wallet: &RootId, _operation: &OperationFamilyId) -> OicResult<Option<FinalizedReservation>> {
        Ok(Some(self.0.clone()))
    }
}

/// An [`InMemoryLedger`] that counts every write call, refused or not.
#[derive(Default)]
pub struct CountingLedger {
    pub inner: InMemoryLedger,
    pub writes: AtomicUsize,
}

impl CountingLedger {
    pub fn writes(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
    }
    fn wrote(&self) {
        self.writes.fetch_add(1, Ordering::SeqCst);
    }
}

impl OneTimeStateLedger for CountingLedger {
    fn allocate(&self, key_id: &KeyId, key_epoch: Epoch, generation: Epoch, session_id: &SigningSessionId) -> OicResult<OneTimeStateRecord> {
        self.wrote();
        self.inner.allocate(key_id, key_epoch, generation, session_id)
    }
    fn consume(&self, record_id: &str, message_hash: Hash32) -> OicResult<()> {
        self.wrote();
        self.inner.consume(record_id, message_hash)
    }
    fn get(&self, record_id: &str) -> OicResult<Option<OneTimeStateRecord>> {
        self.inner.get(record_id)
    }
    fn tombstone_generations_before(&self, key_id: &KeyId, generation: Epoch) -> OicResult<u64> {
        self.wrote();
        self.inner.tombstone_generations_before(key_id, generation)
    }
    fn claim_native_nonce(&self, slot: &NativeNonceSlot, operation: &OperationFamilyId) -> OicResult<()> {
        self.wrote();
        self.inner.claim_native_nonce(slot, operation)
    }
    fn claim_bound_nonce(&self, claim: &BoundNonceClaim) -> OicResult<()> {
        self.wrote();
        self.inner.claim_bound_nonce(claim)
    }
}

/// A validator that cannot be reached.
pub struct Offline(pub ParticipantId);

impl ValidatorLink for Offline {
    fn participant(&self) -> &ParticipantId {
        &self.0
    }
    fn open(&self, _request: &SessionRequest<'_>) -> Result<ProtocolStep, CosignAbort> {
        Err(CosignAbort::Session(OicError::new(ErrorCode::AuthorityUnavailable, "validator unreachable")))
    }
    fn advance(&self, _session_id: &SigningSessionId, _message: &PeerMessage) -> Result<ProtocolStep, CosignAbort> {
        Err(CosignAbort::Session(OicError::new(ErrorCode::AuthorityUnavailable, "validator unreachable")))
    }    fn abort(&self, _session_id: &SigningSessionId) {}
}

/// The registry objects a party verifies a candidate with.
pub struct Registry {
    pub profile: ChainProfile,
    pub wallet: ChainWallet,
    pub key: KeyDescriptor,
    pub asset: Asset,
    pub destination: CounterpartyDestination,
    pub evidence: EvidenceBundle,
}

impl Registry {
    pub fn ctx(&self) -> oic_adapter_api::VerifyContext<'_> {
        oic_adapter_api::VerifyContext {
            profile: &self.profile,
            wallet: &self.wallet,
            key: &self.key,
            asset: &self.asset,
            destination: &self.destination,
            evidence: &self.evidence,
        }
    }

    /// The builder's view of an intent for `amount` with fee limit `max_fee`.
    pub fn build_ctx(&self, candidate: &str, revision: u32, family: &str, amount: u128, max_fee: u128) -> oic_adapter_api::BuildContext {
        oic_adapter_api::BuildContext {
            intent: Intent {
                schema_version: 1,
                intent_id: IntentId::unchecked("intent-1"),
                institution_id: self.key.institution_id.clone(),
                environment_id: self.key.environment_id.clone(),
                vault_id: self.wallet.vault_id.clone(),
                chain_wallet_id: self.wallet.chain_wallet_id.clone(),
                chain_profile_id: self.profile.chain_profile_id.clone(),
                operation: IntentOperation::AssetTransfer {
                    asset_id: self.asset.asset_id.clone(),
                    amount_base_units: Amount(amount),
                    destination_id: self.destination.destination_id.clone(),
                    destination_version: self.destination.version,
                },
                constraints: IntentConstraints {
                    max_network_fee_base_units: Amount(max_fee),
                    approval_mode: ApprovalMode::ExactCandidate,
                    maximum_successful_payments: 1,
                },
                purpose: OperationPurpose::Settlement,
                external_reference: "ref".into(),
                proposer_credential_id: CredentialId::unchecked("cred"),
                created_at: UnixSeconds(OBSERVED_AT - 100),
            },
            wallet: self.wallet.clone(),
            key: self.key.clone(),
            asset: self.asset.clone(),
            destination: self.destination.clone(),
            profile: self.profile.clone(),
            evidence: self.evidence.clone(),
            candidate_id: CandidateId::unchecked(candidate),
            candidate_revision: revision,
            operation_family_id: OperationFamilyId::unchecked(family),
            built_at: UnixSeconds(OBSERVED_AT + 10),
        }
    }
}

pub fn wallet(profile: &ChainProfile, key: &KeyDescriptor, address: Vec<u8>, display: String) -> ChainWallet {
    ChainWallet {
        chain_wallet_id: ChainWalletId::unchecked("wallet-1"),
        vault_id: VaultId::unchecked("vault-1"),
        chain_profile_id: profile.chain_profile_id.clone(),
        network_id: profile.network_id.clone(),
        key_id: key.key_id.clone(),
        key_epoch: key.key_epoch,
        address: Bytes(address),
        address_display: display,
        active: true,
    }
}

pub fn destination(profile: &ChainProfile, address: Vec<u8>, display: String) -> CounterpartyDestination {
    CounterpartyDestination {
        destination_id: DestinationId::unchecked("dest-1"),
        version: 3,
        network_id: profile.network_id.clone(),
        address: Bytes(address),
        address_display: display,
        display_name: "Counterparty".into(),
        allowed_assets: vec![],
        verification_evidence: "test".into(),
        activation_epoch: Epoch(1),
        administrative_signatures: vec![],
    }
}

pub fn evidence(profile: &ChainProfile, items: std::collections::BTreeMap<String, Bytes>) -> EvidenceBundle {
    EvidenceBundle {
        attestations: Vec::new(),
        chain_profile_id: profile.chain_profile_id.clone(),
        network_id: profile.network_id.clone(),
        state: StateReference { height: 1000, hash: Bytes(vec![7; 32]), commitment: "finalized".into() },
        sources: vec![EvidenceSourceId::unchecked("dev-node")],
        trust_level: EvidenceTrustLevel::DevelopmentSimulator,
        observed_at: UnixSeconds(OBSERVED_AT),
        max_staleness_seconds: 60,
        verifier_version: "test".into(),
        items,
    }
}

/// A finalized reservation of `amount` of `asset` to `recipient` at `slot`.
pub fn reservation(wallet: RootId, operation: &str, registry: &Registry, slot: NativeNonceSlot, fee_ceiling: u128) -> FinalizedReservation {
    FinalizedReservation {
        expectation: CosignExpectation {
            wallet,
            operation: op(operation),
            network: registry.profile.network_id.clone(),
            asset: registry.asset.asset.clone(),
            target: CosignTarget::Recipient(registry.destination.address.clone()),
            amount: Amount(AMOUNT),
            fee_ceiling: Amount(fee_ceiling),
            nonce_slot: slot,
            expiry_height: EXPIRY,
            reservation_height: RESERVED_AT,
        },
        heights: HEIGHTS,
    }
}
