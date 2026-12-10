//! How to keep a live public-network test from failing on a node hiccup:
//! wrap the check in [`retry_transient`]. Each live test binary that
//! declares `mod live_retry;` compiles its own copy.
//!
//! Verify: `cargo test -p oic-service-chain-rpc --test public_testnets --test evm_l2_testnets -- --ignored --test-threads 2`.

/// Failures that come from a public RPC endpoint, not from OIC: a rate
/// limit, a pruned or lagging node (`StaleEvidence`), or a load-balanced
/// node that has not yet seen a height or block hash another node just
/// reported.
const TRANSIENT: [&str; 7] = [
    "StaleEvidence",
    "HTTP 429",
    "Too Many Requests",
    "rate limit",
    "invalid block height",
    "not currently canonical",
    "header for hash not found",
];

/// Runs one live check up to three times, 5 s apart, when it fails on a
/// [`TRANSIENT`] public-RPC hiccup. Any other failure fails at once, so a
/// real assertion still fails on the first try.
pub fn retry_transient(check: impl Fn() + std::panic::RefUnwindSafe) {
    for attempt in 1..=3 {
        let Err(panic) = std::panic::catch_unwind(&check) else { return };
        let message = panic.downcast_ref::<String>().cloned().or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
        if attempt == 3 || !TRANSIENT.iter().any(|t| message.contains(t)) {
            std::panic::resume_unwind(panic);
        }
        eprintln!("transient public-RPC failure (attempt {attempt} of 3), retrying in 5 s: {message}");
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
}
