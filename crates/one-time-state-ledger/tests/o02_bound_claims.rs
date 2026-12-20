//! O02.08 (0xTheSingularity/uvm#2344) and the ledger half of O02.10
//! (0xTheSingularity/uvm#2346): digest-bound native nonce claims and the
//! signature a session completed with. Synthetic values only.
//!
//! Verify: `cargo test --locked -p oic-one-time-state-ledger --test o02_bound_claims`

use oic_canonical_encoding::sha256;
use oic_crypto_provider::{BoundNonceClaim, NativeNonceSlot, OneTimeStateLedger};
use oic_domain_types::*;
use oic_one_time_state_ledger::{ExternalHighWater, FileHighWater, FileLedger, InMemoryLedger, LOG_FORMAT, LOG_FORMAT_V2};
use std::path::Path;
use std::sync::Arc;

const EXECUTOR: &str = "0x8ba1f109551bd432803012645ac136ddd64dba72";

fn slot(nonce: u64) -> NativeNonceSlot {
    NativeNonceSlot { network: NetworkId::unchecked("evm-11155111"), account: EXECUTOR.into(), nonce }
}

fn claim(op: &str, nonce: u64, digest: u8) -> BoundNonceClaim {
    BoundNonceClaim { slot: slot(nonce), operation: OperationFamilyId::unchecked(op), candidate_digest: Hash32([digest; 32]) }
}

fn sig(b: u8) -> SignatureBytes {
    SignatureBytes { scheme: SchemeId::EcdsaSecp256k1Keccak256Prehashed, bytes: Bytes(vec![b; 65]) }
}

fn conflict(r: OicResult<()>) {
    assert_eq!(r.unwrap_err().code, ErrorCode::ResourceConflict);
}

/// The O02.08 matrix on any ledger: A at 5 twice is one write; B at 5, A at
/// 6 and A at 5 with changed bytes (a fee-only change) are refused.
fn matrix(ledger: &dyn OneTimeStateLedger, sequence: &dyn Fn() -> u64) {
    let before = sequence();
    ledger.claim_bound_nonce(&claim("op-a", 5, 0xd1)).unwrap();
    ledger.claim_bound_nonce(&claim("op-a", 5, 0xd1)).unwrap();
    assert_eq!(sequence(), before + 1, "an identical retry writes nothing");
    refusals(ledger);
    assert_eq!(sequence(), before + 1, "refusals write nothing");
}

fn refusals(ledger: &dyn OneTimeStateLedger) {
    conflict(ledger.claim_bound_nonce(&claim("op-b", 5, 0xd1)));
    conflict(ledger.claim_bound_nonce(&claim("op-b", 5, 0xd2)));
    conflict(ledger.claim_bound_nonce(&claim("op-a", 6, 0xd1)));
    conflict(ledger.claim_bound_nonce(&claim("op-a", 5, 0xd2)));
    // The generic claim cannot move the operation or take the slot either.
    conflict(ledger.claim_native_nonce(&slot(5), &OperationFamilyId::unchecked("op-b")));
    conflict(ledger.claim_native_nonce(&slot(6), &OperationFamilyId::unchecked("op-a")));
}

/// Durable claims counted straight from the log bytes: frames whose payload
/// names the v2 format. Independent of the ledger's own replay.
fn v2_frames(log: &Path) -> usize {
    let bytes = std::fs::read(log).unwrap();
    let (mut off, mut n) = (0, 0);
    while off + 4 <= bytes.len() {
        let len = u32::from_be_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
        let payload = &bytes[off + 4..off + 4 + len];
        assert_eq!(&bytes[off + 4 + len..off + 4 + len + 32], &sha256(payload).0[..], "frame checksum");
        if payload.windows(LOG_FORMAT_V2.len()).any(|w| w == LOG_FORMAT_V2.as_bytes()) {
            n += 1;
        }
        off += 4 + len + 32;
    }
    assert_eq!(off, bytes.len(), "no torn tail");
    n
}

#[test]
fn o02_08_in_memory_binds_one_digest_per_operation_and_nonce() {
    let ledger = InMemoryLedger::new();
    matrix(&ledger, &|| ledger.sequence());
    let held = ledger.bound_nonce(&slot(5)).unwrap().unwrap();
    assert_eq!(held.claim, claim("op-a", 5, 0xd1));
    assert_eq!(held.signature, None);
    assert_eq!(ledger.bound_nonce(&slot(6)).unwrap(), None);
}

#[test]
fn o02_08_claims_survive_reopen_and_a_stale_restore_is_refused() {
    let disk = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let log = disk.path().join("ledger");
    let mark = Arc::new(FileHighWater::new(elsewhere.path().join("mark")));
    {
        let ledger = FileLedger::open_fenced(&log, mark.clone()).unwrap();
        // One unrelated durable mutation first, so the stale copy is a real log.
        ledger.allocate(&KeyId::unchecked("key-evm-net"), Epoch(1), Epoch(1), &SigningSessionId::unchecked("s-0")).unwrap();
        std::fs::copy(&log, disk.path().join("stale")).unwrap();
        matrix(&ledger, &|| ledger.sequence());
        assert_eq!(ledger.sequence(), 2);
        // An account cleanup (tombstoning old generations) never clears a claim.
        ledger.tombstone_generations_before(&KeyId::unchecked("key-evm-net"), Epoch(2)).unwrap();
    }
    assert_eq!(mark.load().unwrap(), 3);
    assert_eq!(v2_frames(&log), 1, "exactly one durable digest-bound claim");

    for reopen in 0..2 {
        let ledger = FileLedger::open_fenced(&log, mark.clone()).unwrap();
        assert_eq!(ledger.sequence(), 3, "reopen {reopen}");
        assert_eq!(ledger.bound_nonce(&slot(5)).unwrap().unwrap().claim, claim("op-a", 5, 0xd1), "recovered binding");
        ledger.claim_bound_nonce(&claim("op-a", 5, 0xd1)).unwrap();
        refusals(&ledger);
        assert_eq!(ledger.sequence(), 3, "reopen {reopen}: no new write");
    }

    // Restore the copy taken before the claim: below the external mark.
    std::fs::copy(disk.path().join("stale"), &log).unwrap();
    std::fs::write(disk.path().join("ledger.hwm"), b"1").unwrap();
    assert_eq!(FileLedger::open_fenced(&log, mark).err().unwrap().code, ErrorCode::RecoveryRequired);
}

#[test]
fn o02_08_generic_and_bound_claims_do_not_adopt_each_other() {
    let ledger = InMemoryLedger::new();
    let op = |s: &str| OperationFamilyId::unchecked(s);
    // A slot claimed without a digest cannot become digest-bound.
    ledger.claim_native_nonce(&slot(1), &op("legacy")).unwrap();
    conflict(ledger.claim_bound_nonce(&claim("legacy", 1, 0xaa)));
    // A digest-bound slot refuses every generic claim, its own operation
    // included: a generic claim carries no digest, so another signer sharing
    // the ledger could sign other bytes at the nonce (decision D96). Only
    // the identical bound claim is answered, as a no-op.
    ledger.claim_bound_nonce(&claim("op-r0", 2, 0xbb)).unwrap();
    let seq = ledger.sequence();
    conflict(ledger.claim_native_nonce(&slot(2), &op("op-r0")));
    conflict(ledger.claim_native_nonce(&slot(2), &op("other")));
    conflict(ledger.claim_native_nonce(&slot(3), &op("op-r0")));
    ledger.claim_bound_nonce(&claim("op-r0", 2, 0xbb)).unwrap();
    assert_eq!(ledger.sequence(), seq, "refusals and the identical retry write nothing");
    assert_eq!(ledger.bound_nonce(&slot(2)).unwrap().unwrap().claim.candidate_digest, Hash32([0xbb; 32]), "the digest is unchanged");
    conflict(ledger.claim_bound_nonce(&claim("op-r0", 2, 0xbc)));
}

#[test]
fn o02_10_a_completed_signature_is_recorded_once_and_survives_reopen() {
    let disk = tempfile::tempdir().unwrap();
    let log = disk.path().join("ledger");
    let c = claim("op-a", 5, 0xd1);
    {
        let ledger = FileLedger::open(&log, None).unwrap();
        assert_eq!(ledger.record_bound_signature(&c, &sig(1)).unwrap_err().code, ErrorCode::NotFound, "no claim, no completion");
        ledger.claim_bound_nonce(&c).unwrap();
        conflict(ledger.record_bound_signature(&claim("op-a", 5, 0xd2), &sig(1)));
        ledger.record_bound_signature(&c, &sig(1)).unwrap();
        ledger.record_bound_signature(&c, &sig(1)).unwrap();
        assert_eq!(ledger.sequence(), 2);
        conflict(ledger.record_bound_signature(&c, &sig(2)));
    }
    for _ in 0..2 {
        let ledger = FileLedger::open(&log, None).unwrap();
        let held = ledger.bound_nonce(&slot(5)).unwrap().unwrap();
        assert_eq!((held.claim, held.signature), (c.clone(), Some(sig(1))));
        conflict(ledger.record_bound_signature(&c, &sig(2)));
        assert_eq!(ledger.sequence(), 2);
    }
    assert_eq!(v2_frames(&log), 2);
}

/// A log written by the reader before this change (fixture captured from
/// main at 9d2c256) opens unchanged, keeps its legacy claim, and takes
/// digest-bound claims after it without rewriting its bytes.
#[test]
fn o02_08_a_v1_log_migrates_without_rewriting() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v1-ledger.log");
    let v1 = std::fs::read(&fixture).unwrap();
    assert_eq!(sha256(&v1).to_hex(), "fa4d43875b22fc692423ef3cd833df0f92ac5f79d179cddf3a1d91d48dfa5a9d", "fixture unchanged");
    let disk = tempfile::tempdir().unwrap();
    let log = disk.path().join("ledger");
    std::fs::write(&log, &v1).unwrap();
    {
        let ledger = FileLedger::open(&log, Some(4)).unwrap();
        assert_eq!(ledger.sequence(), 4);
        let legacy = slot(4);
        ledger.claim_native_nonce(&legacy, &OperationFamilyId::unchecked("op-legacy")).unwrap();
        conflict(ledger.claim_native_nonce(&legacy, &OperationFamilyId::unchecked("op-b")));
        conflict(ledger.claim_bound_nonce(&claim("op-legacy", 4, 0x01)));
        ledger.claim_bound_nonce(&claim("op-a", 5, 0xd1)).unwrap();
        assert_eq!(ledger.sequence(), 5);
    }
    let after = std::fs::read(&log).unwrap();
    assert_eq!(&after[..v1.len()], &v1[..], "v1 entries are byte-identical");
    assert_eq!(v2_frames(&log), 1);
    assert_eq!(FileLedger::open(&log, None).unwrap().sequence(), 5);
}

/// An entry must name the format its mutation belongs to: a bound claim
/// relabelled v1, or any unknown version, refuses to open.
#[test]
fn o02_08_unknown_or_mislabelled_entry_formats_are_refused() {
    let disk = tempfile::tempdir().unwrap();
    let log = disk.path().join("ledger");
    FileLedger::open(&log, None).unwrap().claim_bound_nonce(&claim("op-a", 5, 0xd1)).unwrap();
    let good = std::fs::read(&log).unwrap();
    for label in [LOG_FORMAT, "oic-one-time-state-log/v9"] {
        let mut bytes = good.clone();
        let len = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
        let at = bytes[4..4 + len].windows(LOG_FORMAT_V2.len()).position(|w| w == LOG_FORMAT_V2.as_bytes()).unwrap() + 4;
        bytes[at..at + label.len()].copy_from_slice(label.as_bytes());
        let sum = sha256(&bytes[4..4 + len]);
        bytes[4 + len..4 + len + 32].copy_from_slice(&sum.0);
        let path = disk.path().join("relabelled");
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(FileLedger::open(&path, None).err().unwrap().code, ErrorCode::RecoveryRequired, "{label}");
    }
}
