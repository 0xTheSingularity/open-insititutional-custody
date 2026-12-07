//! The provisioned reference topology runs as real OS processes: three
//! signer nodes (each with a separate share-holding core child), one
//! authority, one gateway and one witness, over the production transport
//! profile, from nothing but the files `provision` wrote. The chain key is
//! generated among the running signers with `oic-node ceremony`.

mod common;

use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The topologies share 127.0.0.1, whose per-IP handshake quota would make
/// two concurrent runs throttle each other; they run one at a time.
static ONE_TOPOLOGY: Mutex<()> = Mutex::new(());

fn oic_node() -> Command {
    Command::new(env!("CARGO_BIN_EXE_oic-node"))
}

struct Node {
    child: Child,
    name: &'static str,
}

impl Drop for Node {
    fn drop(&mut self) {
        unsafe { libc_kill(self.child.id() as i32) };
        let _ = self.child.wait();
    }
}

/// `kill(pid, SIGTERM)` without a libc dependency in the test.
unsafe fn libc_kill(pid: i32) {
    let _ = Command::new("kill").args(["-TERM", &pid.to_string()]).status();
}

fn spawn(dir: &Path, name: &'static str) -> Node {
    spawn_with(dir, name, &[])
}

fn spawn_with(dir: &Path, name: &'static str, extra: &[&str]) -> Node {
    spawn_in(oic_node(), dir, name, extra)
}

/// [`spawn_with`] from a prepared command, such as one carrying `SOFTHSM2_CONF`.
fn spawn_in(mut command: Command, dir: &Path, name: &'static str, extra: &[&str]) -> Node {
    command.args(["run", "--dir"]).arg(dir).args(extra);
    if name.contains("signer") {
        // Signers read the halt issuer's floor from beside the node dirs.
        let node = dir.file_name().unwrap();
        command.arg("--halt-floor").arg(dir.parent().unwrap().join("halt-floors").join(node));
    }
    let retained = dir.parent().unwrap().join("witness-retained");
    if name.contains("authority") {
        command.arg("--witness-checkpoint").arg(retained.join("authority-checkpoint"));
    }
    if name.contains("witness") {
        command.arg("--retained").arg(&retained);
    }
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn oic-node");
    Node { child, name }
}

/// Wait until the witness has retained an authority checkpoint other than `old`.
fn retained_checkpoint_changes(base: &Path, old: &[u8]) -> Vec<u8> {
    let path = base.join("witness-retained/authority-checkpoint");
    let deadline = Instant::now() + Duration::from_secs(600);
    loop {
        let current = std::fs::read(&path).unwrap();
        if current != old {
            return current;
        }
        assert!(Instant::now() < deadline, "the witness never retained a newer authority checkpoint");
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The descriptor bytes signer `index` stored for the networked chain key:
/// `<node>/keys/<key dir>/descriptor.bin`, the only key directory there.
fn stored_descriptor(base: &Path, index: usize) -> Vec<u8> {
    let keys: Vec<_> = std::fs::read_dir(base.join(format!("node-{index}/keys"))).unwrap().map(|e| e.unwrap().path()).collect();
    assert_eq!(keys.len(), 1, "node-{index} must hold exactly one generated key");
    std::fs::read(keys[0].join("descriptor.bin")).unwrap()
}

/// Copy the authority store (snapshot and high-water mark) between directories.
fn copy_store(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for name in ["authority.json", "authority.json.hwm"] {
        std::fs::copy(from.join(name), to.join(name)).unwrap();
    }
}

#[test]
#[ignore = "minutes-long; CI runs it in the dedicated topology job (cargo test ... -- --ignored)"]
fn provisioned_topology_converges_across_real_processes() {
    let _one = ONE_TOPOLOGY.lock().unwrap_or_else(|e| e.into_inner());
    let out = tempfile::tempdir().unwrap();
    let base = out.path().join("topology");

    // Six distinct ports on 127.0.0.1: one host address, as provision and
    // the production profile's registered-address check both expect here.
    let listeners: Vec<_> = (0..6).map(|_| TcpListener::bind("127.0.0.1:0").unwrap()).collect();
    let addresses: Vec<String> = listeners.iter().map(|l| l.local_addr().unwrap().to_string()).collect();
    drop(listeners);
    let status = oic_node()
        .args(["provision", "--out"])
        .arg(&base)
        .arg("--address")
        .args(&addresses)
        .status()
        .expect("run provision");
    assert!(status.success(), "provision failed");
    for index in 0..6 {
        assert!(base.join(format!("node-{index}/node.json")).exists());
    }
    // The authority store as provisioned: the rollback target used below.
    let stale = out.path().join("authority-stale");
    copy_store(&base.join("node-4"), &stale);
    let provisioned_checkpoint = std::fs::read(base.join("witness-retained/authority-checkpoint")).unwrap();

    // Start everything except the gateway, then let the gateway's --check
    // prove convergence. The production profile shares one IP here, so the
    // per-IP handshake quota and cooldown dominate startup time.
    let started = Instant::now();
    let operator = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();
    let _signers: Vec<Node> = (0..3)
        .map(|i| {
            let extra: &[&str] = if i == 0 { &["--operator-listen", &operator] } else { &[] };
            spawn_with(&base.join(format!("node-{i}")), "signer", extra)
        })
        .collect();
    let authority = spawn(&base.join("node-4"), "authority");
    let witness = spawn(&base.join("node-5"), "witness");
    let check = oic_node()
        .args(["run", "--check", "--check-budget", "600", "--dir"])
        .arg(base.join("node-3"))
        .status()
        .expect("run the gateway check");
    assert!(check.success(), "the topology did not converge");
    println!("topology converged across real processes in {}ms", started.elapsed().as_millis());
    // RFC 0003 §6.2: the authority's open committed, and the witness retains
    // the checkpoint it published.
    let published = retained_checkpoint_changes(&base, &provisioned_checkpoint);
    println!("witness retained the authority checkpoint published after its open");

    // RFC 0003 §13.2 / §8.1: signer 0's operator API reports what its core
    // measured, refuses a missing token, and the authority snapshot is sealed.
    let token = std::fs::read_to_string(base.join("node-0/operator.token")).unwrap();
    let (status, body) = http_get(&operator, "/v1/node/health", Some(&token));
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"signer_core\"") && body.contains("\"halted\":false"), "{body}");
    assert_eq!(http_get(&operator, "/v1/node/health", None).0, 401);
    let (status, metrics) = http_get(&operator, "/v1/node/metrics", Some(&token));
    assert!(status == 200 && metrics.contains("oic_transport_handshake_failures_total"), "{metrics}");
    let snapshot = std::fs::read(base.join("node-4/authority.json")).unwrap();
    assert!(snapshot.starts_with(b"OIC/SEALED"), "the authority snapshot is not sealed at rest");
    // RFC 0003 §8.3: provisioning generated no chain key. The running signer
    // cores generate it over mpc.ceremony, every one stores the same
    // descriptor, and the admins enroll it at epoch 2.
    for index in 0..3 {
        assert_eq!(std::fs::read_dir(base.join(format!("node-{index}/keys"))).unwrap().count(), 0);
    }
    let roots_before = std::fs::read(base.join("node-0/roots.bin")).unwrap();
    let generated = Instant::now();
    let ceremony = oic_node().args(["ceremony", "--base"]).arg(&base).status().expect("run the key ceremony");
    assert!(ceremony.success(), "the networked key ceremony failed");
    println!("networked DKG among the running signers completed in {}ms", generated.elapsed().as_millis());
    let descriptor = stored_descriptor(&base, 0);
    assert!((1..3).all(|index| stored_descriptor(&base, index) == descriptor));
    assert_ne!(std::fs::read(base.join("node-0/roots.bin")).unwrap(), roots_before, "the generated key was not enrolled");
    let again = oic_node().args(["ceremony", "--base"]).arg(&base).status().expect("rerun the key ceremony");
    assert!(!again.success(), "a second ceremony for the same key was accepted");

    // Loss drill, part 1: a cleanly stopped signer must NOT be able to
    // rejoin on its own. Signer::open bumps the persisted instance
    // generation on every open, and the roster pins each signer's
    // generation, so the restarted core is refused with StaleGeneration
    // until an admin quorum commits a roster that approves the new
    // instance. The refusal is the custody property under test.
    let mut _signers = _signers;
    let mut stopped = _signers.remove(2);
    unsafe { libc_kill(stopped.child.id() as i32) };
    let status = stopped.child.wait().unwrap();
    assert!(status.success(), "the stopped signer exited uncleanly: {status}");
    drop(stopped);
    let mut unauthorized = spawn(&base.join("node-2"), "restarted-signer");
    let deadline = Instant::now() + Duration::from_secs(120);
    let refused = loop {
        if let Some(status) = unauthorized.child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "the unauthorized signer restart neither served nor exited");
        std::thread::sleep(Duration::from_millis(200));
    };
    assert!(!refused.success(), "an unauthorized signer restart was accepted");
    drop(unauthorized);

    // Loss drill, part 2: stateless and store-backed roles do restart. A
    // fresh authority process reopens its durable store, and the surviving
    // two signers plus that authority still pass a degraded-quorum check.
    unsafe { libc_kill(authority.child.id() as i32) };
    let mut authority = authority;
    let status = authority.child.wait().unwrap();
    assert!(status.success(), "the stopped authority exited uncleanly: {status}");
    drop(authority);
    // Rollback drill: the whole authority store restored to its provisioned
    // state passes the local high-water mark but is older than the witness's
    // retained checkpoint, so the authority refuses to start.
    let live = out.path().join("authority-live");
    copy_store(&base.join("node-4"), &live);
    copy_store(&stale, &base.join("node-4"));
    let mut rolled_back = spawn(&base.join("node-4"), "authority");
    let deadline = Instant::now() + Duration::from_secs(120);
    let refused = loop {
        if let Some(status) = rolled_back.child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "the rolled-back authority neither served nor exited");
        std::thread::sleep(Duration::from_millis(200));
    };
    assert!(!refused.success(), "an authority restored from an old snapshot started");
    drop(rolled_back);
    copy_store(&live, &base.join("node-4"));
    let authority = spawn(&base.join("node-4"), "authority");
    let degraded = Instant::now();
    let recheck = oic_node()
        .args(["run", "--check", "--check-require", "2", "--check-budget", "600", "--dir"])
        .arg(base.join("node-3"))
        .status()
        .expect("run the degraded-quorum check");
    assert!(recheck.success(), "the surviving quorum did not converge after the losses");
    println!("degraded 2-of-3 quorum with a restarted authority converged in {}ms", degraded.elapsed().as_millis());
    let restarted = retained_checkpoint_changes(&base, &published);

    // Readmission: the admin ceremony stages the next roster epoch with
    // every signer's next instance generation pinned; the fleet rolls onto
    // it, and the signer that was refused above is a member again.
    // Stop the fleet first: the staged epoch activates at once, and a running
    // witness would journal old-epoch checkpoints it could not replay.
    let mut survivors = _signers;
    survivors.push(authority);
    survivors.push(witness);
    for node in &mut survivors {
        unsafe { libc_kill(node.child.id() as i32) };
    }
    for node in &mut survivors {
        let status = node.child.wait().unwrap();
        assert!(status.success(), "{} exited uncleanly before the roll: {status}", node.name);
    }
    drop(survivors);
    // Readmit activates the new epoch at the current whole second, and replay
    // needs every old-epoch observation strictly before it.
    std::thread::sleep(Duration::from_secs(1));
    let ceremony = oic_node().args(["readmit", "--base"]).arg(&base).status().expect("run the readmit ceremony");
    assert!(ceremony.success(), "the readmit ceremony failed");
    let readmitted = Instant::now();
    let mut nodes: Vec<Node> = (0..3).map(|i| spawn(&base.join(format!("node-{i}")), "signer")).collect();
    nodes.push(spawn(&base.join("node-4"), "authority"));
    nodes.push(spawn(&base.join("node-5"), "witness"));
    let full = oic_node()
        .args(["run", "--check", "--check-budget", "600", "--dir"])
        .arg(base.join("node-3"))
        .status()
        .expect("run the post-readmission check");
    assert!(full.success(), "the readmitted topology did not reach full 3-signer convergence");
    println!("readmission: full 3-signer convergence on roster epoch 1 in {}ms", readmitted.elapsed().as_millis());
    // Every restarted core (including the readmitted one) loaded the
    // networked key from its store and accepted the epoch-2 enrollment; a
    // failed load or enrollment check would have stopped its core.
    assert!((0..3).all(|index| stored_descriptor(&base, index) == descriptor));
    // The witness, now on roster epoch 1, keeps following the reopened authority.
    retained_checkpoint_changes(&base, &restarted);

    // Clean shutdown: SIGTERM each long-running node; every exit is clean,
    // including the signer cores their parents stop on the way out.
    for node in &mut nodes {
        unsafe { libc_kill(node.child.id() as i32) };
    }
    for node in &mut nodes {
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = node.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "{} missed the shutdown deadline", node.name);
            std::thread::sleep(Duration::from_millis(100));
        };
        assert!(status.success(), "{} exited uncleanly: {status}", node.name);
    }
}

/// The opt-in hardware profiles across real processes: every sealing key in
/// a SoftHSM2 token, and AWS Nitro-format attestation (test CA) required of
/// every signer. The networked key ceremony first checks each signer's
/// attestation with the root its operator pins and refuses when the
/// documents do not chain to it; with the right root it generates the key,
/// and each signer core seals its share inside the token.
#[test]
#[ignore = "minutes-long; CI runs it in the dedicated topology job (cargo test ... -- --ignored)"]
fn token_sealed_and_attested_topology_generates_its_key() {
    let _one = ONE_TOPOLOGY.lock().unwrap_or_else(|e| e.into_inner());
    let out = tempfile::tempdir().unwrap();
    let hsm = common::SoftHsm::new(out.path());
    let (pki, root) = common::test_ca(out.path(), 3);
    let base = out.path().join("topology");
    let listeners: Vec<_> = (0..6).map(|_| TcpListener::bind("127.0.0.1:0").unwrap()).collect();
    let addresses: Vec<String> = listeners.iter().map(|l| l.local_addr().unwrap().to_string()).collect();
    drop(listeners);
    let status = hsm
        .command()
        .args(["provision", "--out"])
        .arg(&base)
        .arg("--address")
        .args(&addresses)
        .args(hsm.provision_args())
        .args(["--tee-measurement", &common::measurement_hex(), "--tee-max-age", "3600", "--tee-root-certificate"])
        .arg(&root)
        .status()
        .expect("run provision");
    assert!(status.success(), "provision failed");
    for index in 0..3 {
        let dir = base.join(format!("node-{index}"));
        common::place(&dir, &common::document(&pki, &common::binding(&dir)));
    }

    let started = Instant::now();
    let mut nodes: Vec<Node> = (0..3).map(|i| spawn_in(hsm.command(), &base.join(format!("node-{i}")), "signer", &[])).collect();
    nodes.push(spawn_in(hsm.command(), &base.join("node-4"), "authority", &[]));
    nodes.push(spawn(&base.join("node-5"), "witness"));
    let check = hsm.command().args(["run", "--check", "--check-budget", "600", "--dir"]).arg(base.join("node-3")).status().expect("run the gateway check");
    assert!(check.success(), "the token-sealed, attested topology did not converge");
    println!("token-sealed, attested topology converged in {}ms", started.elapsed().as_millis());

    // The ceremony pins the AWS root by default: test-CA documents do not
    // chain to it, so it refuses before any share exists.
    let refused = hsm.command().args(["ceremony", "--base"]).arg(&base).output().expect("run the key ceremony");
    assert!(!refused.status.success(), "a ceremony accepted signers whose attestation does not chain to its root");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("does not verify"), "{}", String::from_utf8_lossy(&refused.stderr));
    assert!((0..3).all(|index| std::fs::read_dir(base.join(format!("node-{index}/keys"))).unwrap().count() == 0));

    let ceremony = hsm.command().args(["ceremony", "--base"]).arg(&base).arg("--tee-root-certificate").arg(&root).output().expect("run the key ceremony");
    assert!(ceremony.status.success(), "the attested ceremony failed: {}", String::from_utf8_lossy(&ceremony.stderr));
    let printed = String::from_utf8_lossy(&ceremony.stdout);
    assert_eq!(printed.matches("attests approved build").count(), 3, "{printed}");
    let descriptor = stored_descriptor(&base, 0);
    for index in 0..3 {
        assert_eq!(stored_descriptor(&base, index), descriptor);
        let keys: Vec<_> = std::fs::read_dir(base.join(format!("node-{index}/keys"))).unwrap().map(|e| e.unwrap().path()).collect();
        let sealed = std::fs::read(keys[0].join("share.sealed")).unwrap();
        // Sealed by the provider's key-protection path, inside the token.
        assert_eq!(&sealed[..8], b"OICSEAL2", "node-{index}'s share was not sealed by the token");
        assert_eq!(&sealed[8..16], oic_key_protection_pkcs11::MAGIC);
    }
    for node in &mut nodes {
        unsafe { libc_kill(node.child.id() as i32) };
    }
    for node in &mut nodes {
        let status = node.child.wait().unwrap();
        assert!(status.success(), "{} exited uncleanly: {status}", node.name);
    }
}

/// One HTTP/1.1 GET over a plain socket; returns the status and body.
fn http_get(address: &str, path: &str, token: Option<&str>) -> (u16, String) {
    use std::io::{Read as _, Write as _};
    let mut stream = std::net::TcpStream::connect(address).expect("connect to the operator API");
    let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    write!(stream, "GET {path} HTTP/1.1\r\nHost: {address}\r\n{auth}Connection: close\r\n\r\n").unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let status = response.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let body = response.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (status, body)
}
