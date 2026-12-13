//! End-to-end test: run the real `oic` binary's `demo` subcommand and assert the
//! full custody flow ran — all four chains settled, the theft was blocked, and a
//! non-empty signed audit journal was produced.
//!
//! Run with `cargo test -p oic-cli --test demo`. Each test spawns the binary
//! Cargo built for this package, so it exercises argument parsing, output,
//! and exit codes exactly as a user or the custody-check action sees them.

use std::process::Command;

/// `oic demo` exits 0 and prints every settlement section, THEFT BLOCKED,
/// and an audit journal line with at least one entry.
#[test]
fn oic_demo_runs_full_flow_and_blocks_theft() {
    let output = Command::new(env!("CARGO_BIN_EXE_oic"))
        .arg("demo")
        .output()
        .expect("spawn oic demo");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        output.status.success(),
        "oic demo exited non-zero: {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );

    // Every chain settled.
    for (n, chain) in ["EVM", "Solana", "Bitcoin", "XRPL"].into_iter().enumerate() {
        assert!(
            stdout.contains(&format!("[{}/4] {chain} transfer", n + 1)),
            "missing {chain} settlement section:\n{stdout}"
        );
        assert!(
            stdout.contains(&format!("{chain} SETTLED")),
            "{chain} did not settle:\n{stdout}"
        );
    }

    // The headline whoa.
    assert!(
        stdout.contains("THEFT BLOCKED"),
        "theft was not blocked:\n{stdout}"
    );

    // A non-empty signed audit journal line.
    let journal_line = stdout
        .lines()
        .find(|l| l.contains("journal entries:"))
        .expect("missing audit journal line");
    let count: u64 = journal_line
        .split("journal entries:")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    assert!(
        count >= 1,
        "audit journal is empty: {journal_line:?}\n{stdout}"
    );
}

/// `oic demo --check` is what the custody-check GitHub Action runs: one PASS
/// line per assertion, a final RESULT line, and exit code 0.
#[test]
fn oic_demo_check_reports_each_assertion_and_passes() {
    let output = Command::new(env!("CARGO_BIN_EXE_oic"))
        .args(["demo", "--check"])
        .output()
        .expect("spawn oic demo --check");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(
        output.status.code(),
        Some(0),
        "oic demo --check did not pass\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    for assertion in [
        "PASS  dev-only guard",
        "PASS  EVM transfer settled",
        "PASS  Solana transfer settled",
        "PASS  Bitcoin transfer settled",
        "PASS  XRPL transfer settled",
        "PASS  theft blocked",
        "PASS  audit export verified",
    ] {
        assert!(
            stdout.lines().any(|l| l.starts_with(assertion)),
            "missing {assertion:?}:\n{stdout}"
        );
    }
    assert_eq!(
        stdout.lines().last(),
        Some("RESULT: PASS"),
        "missing final RESULT line:\n{stdout}"
    );
}
