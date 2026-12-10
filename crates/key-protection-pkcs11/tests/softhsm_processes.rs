//! How to check that a process finds a SoftHSM2 token that other processes
//! are logging in to at the same time, as the signer cores of one topology
//! do when they start together on a shared token directory.
//!
//! SoftHSM2 reads its token directory only in `C_Initialize` and skips a
//! token whose `token.object` another process is rewriting at that moment
//! (every `C_Login` rewrites it). This binary re-executes itself: each child
//! opens the key once, in a fresh process, while every other child logs in.
//! Requires SoftHSM2, like `tests/softhsm.rs`. A separate binary from that
//! one because here the crate under test, not the test, must be the code
//! that initializes the module.
//!
//! Verify: cargo test -p oic-key-protection-pkcs11 --test softhsm_processes

use oic_key_protection_pkcs11::{Pkcs11Config, Pkcs11KeyProtection};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

const TOKEN: &str = "shared-token";
const KEY: &str = "share-sealing";
const ROLE: &str = "OIC_PKCS11_TEST_ROLE";
const TEST: &str = "token_written_by_another_process_is_found";
const CHILDREN: usize = 24;
const ROUNDS: usize = 3;

fn module_path() -> PathBuf {
    if let Some(path) = std::env::var_os("OIC_PKCS11_MODULE") {
        return path.into();
    }
    [
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/local/lib/softhsm/libsofthsm2.so",
        "/opt/homebrew/lib/softhsm/libsofthsm2.so",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|p| p.exists())
    .expect("SoftHSM2 is not installed: run `sudo apt-get install softhsm2` (see .agents/setup) or set OIC_PKCS11_MODULE")
}

fn config() -> Pkcs11Config {
    Pkcs11Config { module: module_path(), token_label: TOKEN.into(), key_label: KEY.into(), user_pin: Zeroizing::new("user-pin-1234".into()) }
}

fn child(conf: &Path, role: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(["--exact", TEST, "--nocapture", "--test-threads", "1"]).env("SOFTHSM2_CONF", conf).env(ROLE, role);
    command
}

#[test]
fn token_written_by_another_process_is_found() {
    match std::env::var(ROLE).as_deref() {
        Ok("generate") => {
            Pkcs11KeyProtection::generate(&config()).unwrap();
            return;
        }
        Ok("open") => {
            // Exit non-zero, with the error, when the token is not found.
            if let Err(e) = Pkcs11KeyProtection::open(&config()) {
                eprintln!("OPEN FAILED: {e}");
                std::process::exit(3);
            }
            return;
        }
        _ => {}
    }
    let dir = tempfile::tempdir().unwrap();
    let tokens = dir.path().join("tokens");
    std::fs::create_dir(&tokens).unwrap();
    let conf = dir.path().join("softhsm2.conf");
    std::fs::write(&conf, format!("directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n", tokens.display())).unwrap();
    let status = Command::new("softhsm2-util")
        .env("SOFTHSM2_CONF", &conf)
        .args(["--init-token", "--free", "--label", TOKEN, "--so-pin", "so-pin-5678", "--pin", "user-pin-1234"])
        .stdout(Stdio::null())
        .status()
        .expect("softhsm2-util is not installed: run `sudo apt-get install softhsm2` (see .agents/setup)");
    assert!(status.success(), "softhsm2-util --init-token failed");
    assert!(child(&conf, "generate").status().unwrap().success(), "generating the key failed");

    let mut failures = Vec::new();
    for _ in 0..ROUNDS {
        let children: Vec<_> = (0..CHILDREN).map(|_| child(&conf, "open").stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap()).collect();
        for child in children {
            let output = child.wait_with_output().unwrap();
            if !output.status.success() {
                failures.push(String::from_utf8_lossy(&output.stderr).lines().filter(|l| l.contains("OPEN FAILED")).collect::<Vec<_>>().join("; "));
            }
        }
    }
    assert!(failures.is_empty(), "{} of {} processes did not open the key: {failures:?}", failures.len(), CHILDREN * ROUNDS);
}
