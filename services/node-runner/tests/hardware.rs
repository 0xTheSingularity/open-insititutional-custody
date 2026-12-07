//! The opt-in hardware profiles over the real `oic-node` binary, without a
//! network: `provision` keeps every sealing key in a SoftHSM2 token and
//! requires AWS Nitro-format attestation of every signer, and a signer's
//! share-holding core (`oic-node core`) refuses to start, before it opens its
//! sealing key, unless it presents an approved, bound, non-debug document.
//!
//! The documents are signed by a test CA; SoftHSM2 is a software token. No
//! Nitro enclave or hardware HSM is involved. RFC 0001 A38: a debug or
//! unapproved image never opens the sealing key.

mod common;

use common::*;
use oic_tee_attestation::fixtures::FixtureDocument;
use std::net::TcpListener;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

/// Run signer `dir`'s core until it is ready (then stop it) or exits.
/// `Ok(())` when it served; `Err(stderr)` when it refused to start.
fn core(hsm: &SoftHsm, dir: &Path) -> Result<(), String> {
    let floor = dir.parent().unwrap().join("halt-floors").join(dir.file_name().unwrap());
    let _ = std::fs::remove_file(dir.join("ready"));
    let mut child = hsm.command().args(["core", "--dir"]).arg(dir).arg("--halt-floor").arg(floor).stderr(Stdio::piped()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if dir.join("ready").exists() {
            std::fs::write(dir.join("stop"), []).unwrap();
            assert!(child.wait().unwrap().success(), "the core did not stop cleanly");
            std::fs::remove_file(dir.join("stop")).unwrap();
            return Ok(());
        }
        if let Some(status) = child.try_wait().unwrap() {
            assert!(!status.success(), "the core exited 0 without becoming ready");
            let mut stderr = String::new();
            std::io::Read::read_to_string(child.stderr.as_mut().unwrap(), &mut stderr).unwrap();
            return Err(stderr);
        }
        assert!(Instant::now() < deadline, "the core neither became ready nor exited");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn refused(result: Result<(), String>, expected: &str) {
    let stderr = result.expect_err("the core started");
    assert!(stderr.contains(expected), "expected {expected:?} in: {stderr}");
}

#[test]
fn signer_cores_open_their_token_key_only_after_an_approved_attestation() {
    let out = tempfile::tempdir().unwrap();
    let hsm = SoftHsm::new(out.path());
    let (pki, root) = test_ca(out.path(), 7);
    let base = out.path().join("topology");
    let listeners: Vec<_> = (0..6).map(|_| TcpListener::bind("127.0.0.1:0").unwrap()).collect();
    let addresses: Vec<String> = listeners.iter().map(|l| l.local_addr().unwrap().to_string()).collect();
    drop(listeners);
    let output = hsm
        .command()
        .args(["provision", "--out"])
        .arg(&base)
        .arg("--address")
        .args(&addresses)
        .args(hsm.provision_args())
        .args(["--tee-measurement", &measurement_hex(), "--tee-root-certificate"])
        .arg(&root)
        .output()
        .unwrap();
    assert!(output.status.success(), "provision failed: {}", String::from_utf8_lossy(&output.stderr));

    // No sealing or at-rest key exists outside the token.
    for index in 0..6 {
        let dir = base.join(format!("node-{index}"));
        assert!(!dir.join("sealing.key").exists() && !dir.join("storage.key").exists(), "node-{index} has a key file");
        let config = std::fs::read_to_string(dir.join("node.json")).unwrap();
        assert_eq!(config.contains("\"key_protection\""), index != 5, "node-{index}: {config}");
        assert_eq!(config.contains("\"tee_attestation\""), index < 3, "node-{index}: {config}");
    }
    // The authority snapshot provision created is sealed by the token key.
    let snapshot = std::fs::read(base.join("node-4/authority.json")).unwrap();
    assert!(snapshot.starts_with(oic_at_rest::PROTECTED_MAGIC));
    assert_eq!(&snapshot[oic_at_rest::PROTECTED_MAGIC.len()..][..8], oic_key_protection_pkcs11::MAGIC);

    let node0 = base.join("node-0");
    let bound = binding(&node0);
    assert_ne!(bound, binding(&base.join("node-1")));

    // No document yet.
    refused(core(&hsm, &node0), "attestation document");
    // A debug-mode enclave (PCR0-2 zero), correctly bound.
    place(&node0, &pki.document(&FixtureDocument::new(now().0 * 1000, [0; 48], [0; 48], [0; 48]).with_user_data(&bound)));
    refused(core(&hsm, &node0), "debug");
    // Another image.
    place(&node0, &pki.document(&FixtureDocument::new(now().0 * 1000, PCR0, PCR1, [0xbb; 48]).with_user_data(&bound)));
    refused(core(&hsm, &node0), "not an approved build");
    // Signer 1's document replayed by signer 0.
    place(&node0, &document(&pki, &binding(&base.join("node-1"))));
    refused(core(&hsm, &node0), "user_data");
    // The right image, signed by a CA the core does not pin.
    let (other, _) = test_ca(out.path(), 8);
    place(&node0, &document(&other, &bound));
    refused(core(&hsm, &node0), "does not verify");
    // A stale document.
    place(&node0, &pki.document(&FixtureDocument::new((now().0 - 3600) * 1000, PCR0, PCR1, PCR2).with_user_data(&bound)));
    refused(core(&hsm, &node0), "older than the allowed age");
    // The roster requires attestation: dropping it from node.json does not lift it.
    let config_path = node0.join("node.json");
    let config = std::fs::read_to_string(&config_path).unwrap();
    let mut json: serde_json::Value = serde_json::from_str(&config).unwrap();
    json.as_object_mut().unwrap().remove("tee_attestation");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
    refused(core(&hsm, &node0), "has no tee_attestation");
    std::fs::write(&config_path, config).unwrap();

    // The approved, bound, fresh document: the core opens its token key and serves.
    place(&node0, &document(&pki, &bound));
    core(&hsm, &node0).expect("the attested core did not start");
}
