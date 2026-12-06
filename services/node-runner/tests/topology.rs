//! The provisioned reference topology runs as real OS processes: three
//! signer nodes (each with a separate share-holding core child), one
//! authority and one gateway, over the production transport profile, from
//! nothing but the files `provision` wrote.

use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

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
    let mut command = oic_node();
    command.args(["run", "--dir"]).arg(dir).args(extra);
    if name.contains("signer") {
        // Signers read the halt issuer's floor from beside the node dirs.
        let node = dir.file_name().unwrap();
        command.arg("--halt-floor").arg(dir.parent().unwrap().join("halt-floors").join(node));
    }
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn oic-node");
    Node { child, name }
}

#[test]
#[ignore = "minutes-long; CI runs it in the dedicated topology job (cargo test ... -- --ignored)"]
fn provisioned_topology_converges_across_real_processes() {
    let out = tempfile::tempdir().unwrap();
    let base = out.path().join("topology");

    // Five distinct ports on 127.0.0.1: one host address, as provision and
    // the production profile's registered-address check both expect here.
    let listeners: Vec<_> = (0..5).map(|_| TcpListener::bind("127.0.0.1:0").unwrap()).collect();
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
    for index in 0..5 {
        assert!(base.join(format!("node-{index}/node.json")).exists());
    }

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
    let check = oic_node()
        .args(["run", "--check", "--check-budget", "600", "--dir"])
        .arg(base.join("node-3"))
        .status()
        .expect("run the gateway check");
    assert!(check.success(), "the topology did not converge");
    println!("topology converged across real processes in {}ms", started.elapsed().as_millis());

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
    let authority = spawn(&base.join("node-4"), "authority");
    let degraded = Instant::now();
    let recheck = oic_node()
        .args(["run", "--check", "--check-require", "2", "--check-budget", "600", "--dir"])
        .arg(base.join("node-3"))
        .status()
        .expect("run the degraded-quorum check");
    assert!(recheck.success(), "the surviving quorum did not converge after the losses");
    println!("degraded 2-of-3 quorum with a restarted authority converged in {}ms", degraded.elapsed().as_millis());

    // Readmission: the admin ceremony stages the next roster epoch with
    // every signer's next instance generation pinned; the fleet rolls onto
    // it, and the signer that was refused above is a member again.
    let ceremony = oic_node().args(["readmit", "--base"]).arg(&base).status().expect("run the readmit ceremony");
    assert!(ceremony.success(), "the readmit ceremony failed");
    let mut survivors = _signers;
    survivors.push(authority);
    for node in &mut survivors {
        unsafe { libc_kill(node.child.id() as i32) };
    }
    for node in &mut survivors {
        let status = node.child.wait().unwrap();
        assert!(status.success(), "{} exited uncleanly before the roll: {status}", node.name);
    }
    drop(survivors);
    let readmitted = Instant::now();
    let mut nodes: Vec<Node> = (0..3).map(|i| spawn(&base.join(format!("node-{i}")), "signer")).collect();
    nodes.push(spawn(&base.join("node-4"), "authority"));
    let full = oic_node()
        .args(["run", "--check", "--check-budget", "600", "--dir"])
        .arg(base.join("node-3"))
        .status()
        .expect("run the post-readmission check");
    assert!(full.success(), "the readmitted topology did not reach full 3-signer convergence");
    println!("readmission: full 3-signer convergence on roster epoch 1 in {}ms", readmitted.elapsed().as_millis());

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
