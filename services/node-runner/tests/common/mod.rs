//! Shared setup for the opt-in hardware profiles: a SoftHSM2 token and AWS
//! Nitro-format attestation documents signed by a test CA.
//!
//! SoftHSM2 must be installed (`.agents/setup` installs it); the helpers
//! panic with instructions rather than skip. Set `OIC_PKCS11_MODULE` to use
//! a module at another path. Nothing here involves real HSM or Nitro hardware.

#![allow(dead_code)] // each test binary uses a different subset

use oic_domain_types::UnixSeconds;
use oic_tee_attestation::fixtures::{FixtureDocument, TestNitroPki};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const TOKEN: &str = "oic-dev-topology";
pub const PCR0: [u8; 48] = [0xa0; 48];
pub const PCR1: [u8; 48] = [0xa1; 48];
pub const PCR2: [u8; 48] = [0xa2; 48];

pub fn oic_node() -> Command {
    Command::new(env!("CARGO_BIN_EXE_oic-node"))
}

pub fn module_path() -> PathBuf {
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

/// A SoftHSM2 configuration whose tokens live under `dir`, with one
/// initialized token labelled [`TOKEN`], and a mode-0600 PIN file.
pub struct SoftHsm {
    pub conf: PathBuf,
    pub module: PathBuf,
    pub pin_file: PathBuf,
}

impl SoftHsm {
    pub fn new(dir: &Path) -> Self {
        let tokens = dir.join("softhsm-tokens");
        std::fs::create_dir_all(&tokens).unwrap();
        let conf = dir.join("softhsm2.conf");
        std::fs::write(&conf, format!("directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n", tokens.display())).unwrap();
        let status = Command::new("softhsm2-util")
            .env("SOFTHSM2_CONF", &conf)
            .args(["--init-token", "--free", "--label", TOKEN, "--so-pin", "so-pin-5678", "--pin", "user-pin-1234"])
            .stdout(std::process::Stdio::null())
            .status()
            .expect("softhsm2-util is not installed: run `sudo apt-get install softhsm2` (see .agents/setup)");
        assert!(status.success(), "softhsm2-util --init-token failed");
        let pin_file = dir.join("token.pin");
        std::fs::write(&pin_file, "user-pin-1234\n").unwrap();
        std::fs::set_permissions(&pin_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        Self { conf, module: module_path(), pin_file }
    }

    /// `oic-node` with this token's configuration in its environment.
    pub fn command(&self) -> Command {
        let mut command = oic_node();
        command.env("SOFTHSM2_CONF", &self.conf);
        command
    }

    /// The `provision` flags that keep every sealing key in the token.
    pub fn provision_args(&self) -> Vec<String> {
        vec![
            "--pkcs11-module".into(),
            self.module.display().to_string(),
            "--pkcs11-token".into(),
            TOKEN.into(),
            "--pkcs11-pin-file".into(),
            self.pin_file.display().to_string(),
        ]
    }
}

pub fn now() -> UnixSeconds {
    UnixSeconds(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs())
}

/// A test CA valid from an hour ago to a day from now, with its root
/// written to `dir/test-nitro-root.der`.
pub fn test_ca(dir: &Path, seed: u8) -> (TestNitroPki, PathBuf) {
    let now = now();
    let pki = TestNitroPki::new(seed, UnixSeconds(now.0 - 3600), UnixSeconds(now.0 + 86_400));
    let root = dir.join(format!("test-nitro-root-{seed}.der"));
    std::fs::write(&root, &pki.root_der).unwrap();
    (pki, root)
}

/// The approved measurement of the image with PCR0..2, as `oic-node
/// tee-measurement` prints it.
pub fn measurement_hex() -> String {
    let output = oic_node()
        .args(["tee-measurement", "--pcr0", &hex::encode(PCR0), "--pcr1", &hex::encode(PCR1), "--pcr2", &hex::encode(PCR2)])
        .output()
        .unwrap();
    assert!(output.status.success());
    let printed = String::from_utf8(output.stdout).unwrap().trim().to_string();
    assert_eq!(printed, oic_tee_attestation::nitro::nitro_measurement(&PCR0, &PCR1, &PCR2).unwrap().to_hex());
    printed
}

/// The `user_data` node `dir` must attest, as `oic-node attestation-binding` prints it.
pub fn binding(dir: &Path) -> Vec<u8> {
    let output = oic_node().args(["attestation-binding", "--dir"]).arg(dir).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    hex::decode(String::from_utf8(output.stdout).unwrap().trim()).unwrap()
}

/// A document for the approved image, made now and bound to `user_data`.
pub fn document(pki: &TestNitroPki, user_data: &[u8]) -> Vec<u8> {
    pki.document(&FixtureDocument::new(now().0 * 1000, PCR0, PCR1, PCR2).with_user_data(user_data))
}

/// Put `document` where signer `dir`'s `node.json` expects it.
pub fn place(dir: &Path, document: &[u8]) {
    std::fs::write(dir.join("tee/attestation.cbor"), document).unwrap();
}
