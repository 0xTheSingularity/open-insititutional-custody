//! O05.09 (uvm#2475) and O05.10 (uvm#2476), signer half: a crash at each
//! step of a bound co-sign, a restart of the fenced file ledger, and a
//! rolled-back image. Not audited; never use with real funds.
//!
//! Each step is what the sidecar does in order: check the binding (the
//! candidate's exact bytes), claim `(nonce slot, operation)` durably,
//! release the share (consume the one-time record), reply. After a crash at
//! each point the ledger reopens once and must hold exactly one binding of
//! the slot; an identical retry adds no ledger entry; changed bytes under
//! the same operation and nonce are refused before the ledger; another
//! operation at the slot is refused by the ledger. A restored older image
//! is refused against the external mark, which stays where it was.
//!
//! The ledger binds the slot to the operation, not to the candidate digest:
//! the binding's commitment check is what refuses changed bytes, and it
//! holds only while the sidecar re-reads the binding. Persisting the digest
//! with the claim is O02's durable claim API.
//!
//! Verify: `cargo test --locked -p oic-cosign --test o05_restart`
mod o05_support;

use o05_support::*;
use oic_cosign::finalized::*;
use oic_crypto_provider::*;
use oic_domain_types::*;
use oic_one_time_state_ledger::{ExternalHighWater, FileHighWater, FileLedger};
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn candidate(operation: &str, bytes: &[u8]) -> Candidate {
    Candidate {
        candidate_id: CandidateId::unchecked("cand-1"),
        candidate_revision: 1,
        intent_id: IntentId::unchecked("intent-1"),
        operation_family_id: OperationFamilyId::unchecked(operation),
        chain_profile_id: ChainProfileId::unchecked("evm-sepolia-v1"),
        adapter_id: AdapterId::unchecked("evm"),
        adapter_version: "1".into(),
        native_unsigned_bytes: Bytes(bytes.to_vec()),
        signing_payloads: Vec::new(),
        evidence_bundle_hash: Hash32::ZERO,
        built_at: UnixSeconds(0),
    }
}

const APPROVED: &[u8] = b"\x02approved type-2 bytes, nonce 5";
const CHANGED: &[u8] = b"\x02changed type-2 bytes, nonce 5";

/// The node's binding for op-a and the approved bytes.
fn binding() -> Binding {
    let mut b = sample(h(0x55), "key-evm-exec", evm_slot());
    b.candidate_commitment = candidate_binding_commitment(&candidate("op-a", APPROVED));
    KeyedCut(CUT_KEY).sign(b)
}

/// The sidecar's pre-ledger check and its durable claim.
fn check_and_claim(ledger: &FileLedger, b: &Binding, c: &Candidate) -> Result<(), String> {
    KeyedCut(CUT_KEY).verify(b).map_err(|e| e.to_string())?;
    if candidate_binding_commitment(c) != b.candidate_commitment || c.operation_family_id != b.operation {
        return Err(BindingRefusal::CandidateCommitment.to_string());
    }
    ledger
        .claim_native_nonce(&b.nonce_slot, &c.operation_family_id)
        .map_err(|e| format!("{:?}", e.code))
}

/// The share release: one one-time record, consumed for the signing digest.
fn release_share(ledger: &FileLedger) -> String {
    let record = ledger
        .allocate(
            &KeyId::unchecked("key-evm-exec"),
            Epoch(1),
            Epoch(1),
            &SigningSessionId::unchecked("s-1"),
        )
        .unwrap();
    ledger.consume(&record.record_id, h(0x77)).unwrap();
    record.record_id
}

struct Disk {
    _dirs: (tempfile::TempDir, tempfile::TempDir),
    log: PathBuf,
    mark: Arc<FileHighWater>,
}

fn disk() -> Disk {
    let (data, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let log = data.path().join("ledger");
    let mark = Arc::new(FileHighWater::new(elsewhere.path().join("mark")));
    Disk {
        log,
        mark,
        _dirs: (data, elsewhere),
    }
}

fn open(d: &Disk) -> FileLedger {
    FileLedger::open_fenced(&d.log, d.mark.clone()).unwrap()
}

fn copy(from: &Path, to: &Path) {
    std::fs::copy(from, to).unwrap();
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Crash {
    BeforeClaim,
    AfterClaim,
    AfterShare,
    BeforeReply,
}

#[test]
fn a_crash_at_each_step_reopens_to_one_binding_of_the_slot() {
    let b = binding();
    let approved = candidate("op-a", APPROVED);
    let mut matrix = Vec::new();
    for crash in [
        Crash::BeforeClaim,
        Crash::AfterClaim,
        Crash::AfterShare,
        Crash::BeforeReply,
    ] {
        let d = disk();
        let mut record = None;
        {
            let ledger = open(&d);
            if crash != Crash::BeforeClaim {
                check_and_claim(&ledger, &b, &approved).unwrap();
            }
            if matches!(crash, Crash::AfterShare | Crash::BeforeReply) {
                record = Some(release_share(&ledger));
            }
            // The process dies here: the ledger is dropped without a reply.
        }
        let ledger = open(&d);
        let after_restart = ledger.sequence();
        assert_eq!(
            d.mark.load().unwrap(),
            after_restart,
            "{crash:?}: the external mark covers the log"
        );

        // Changed bytes under the same operation and nonce: refused before the ledger.
        assert!(
            check_and_claim(&ledger, &b, &candidate("op-a", CHANGED)).is_err(),
            "{crash:?}"
        );
        assert_eq!(
            ledger.sequence(),
            after_restart,
            "{crash:?}: no write for changed bytes"
        );
        // An identical retry binds the slot once, whatever the crash point:
        // before the claim it is the first claim, after it no entry is added.
        check_and_claim(&ledger, &b, &approved).unwrap();
        let after_retry = ledger.sequence();
        let expected = if crash == Crash::BeforeClaim {
            after_restart + 1
        } else {
            after_restart
        };
        assert_eq!(after_retry, expected, "{crash:?}");
        check_and_claim(&ledger, &b, &approved).unwrap();
        assert_eq!(
            ledger.sequence(),
            after_retry,
            "{crash:?}: a second identical retry writes nothing"
        );
        // Another operation at the slot, even with a binding of its own.
        let mut other = b.clone();
        other.operation = OperationFamilyId::unchecked("op-b");
        other.candidate_commitment = candidate_binding_commitment(&candidate("op-b", CHANGED));
        let other = KeyedCut(CUT_KEY).sign(other);
        assert_eq!(
            check_and_claim(&ledger, &other, &candidate("op-b", CHANGED)),
            Err("ResourceConflict".to_string()),
            "{crash:?}"
        );
        assert_eq!(ledger.sequence(), after_retry, "{crash:?}");
        // A released share stays consumed after restart.
        if let Some(id) = &record {
            assert!(ledger.get(id).unwrap().unwrap().consumed, "{crash:?}");
        }
        matrix.push((crash, after_restart, after_retry));
    }
    assert_eq!(matrix.len(), 4);
}

#[test]
fn a_restored_older_image_is_refused_and_the_mark_is_kept() {
    let d = disk();
    let pre_claim = d.log.with_extension("pre-claim");
    {
        let ledger = open(&d);
        release_share(&ledger);
        copy(&d.log, &pre_claim);
        check_and_claim(&ledger, &binding(), &candidate("op-a", APPROVED)).unwrap();
    }
    let mark = d.mark.load().unwrap();
    assert!(mark > 0);
    let post_claim = d.log.with_extension("post-claim");
    copy(&d.log, &post_claim);

    // Restoring the pre-claim image would free the slot: refused.
    copy(&pre_claim, &d.log);
    let err = FileLedger::open_fenced(&d.log, d.mark.clone())
        .err()
        .unwrap();
    assert_eq!(err.code, ErrorCode::RecoveryRequired);
    assert_eq!(
        d.mark.load().unwrap(),
        mark,
        "a refused restore does not lower the mark"
    );

    // The post-claim image is current: it opens and still holds the claim.
    copy(&post_claim, &d.log);
    let ledger = open(&d);
    assert_eq!(ledger.sequence(), mark);
    assert_eq!(
        ledger
            .claim_native_nonce(&evm_slot(), &OperationFamilyId::unchecked("op-b"))
            .unwrap_err()
            .code,
        ErrorCode::ResourceConflict
    );
}

#[test]
fn a_rotated_committee_or_key_epoch_retires_old_authority_but_keeps_the_claim() {
    let d = disk();
    let ledger = open(&d);
    let b = binding();
    check_and_claim(&ledger, &b, &candidate("op-a", APPROVED)).unwrap();
    let mut session = OpenBinding::open(b.clone(), &KeyedCut(CUT_KEY)).unwrap();
    let claimed = ledger.sequence();

    // After rotation, the old session's next round is refused...
    for rotate in [
        &(|x: &mut Binding| x.committee = h(0x56)) as &dyn Fn(&mut Binding),
        &|x: &mut Binding| x.key_epoch = Epoch(2),
    ] {
        let mut fresh = b.clone();
        fresh.cut.head = 120;
        rotate(&mut fresh);
        assert!(matches!(
            session.recheck(&KeyedCut(CUT_KEY).sign(fresh), &KeyedCut(CUT_KEY)),
            Err(BindingRefusal::Changed(_))
        ));
    }
    // ...and the claim survives: the slot cannot be reused by a new order.
    assert_eq!(
        ledger
            .claim_native_nonce(&evm_slot(), &OperationFamilyId::unchecked("op-new"))
            .unwrap_err()
            .code,
        ErrorCode::ResourceConflict
    );
    assert_eq!(ledger.sequence(), claimed);
}
