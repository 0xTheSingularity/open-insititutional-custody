//! Writes `tests/fixtures/primes-128-user.json`, the safe primes of the
//! user-share tests (`tests/user_share.rs`).
//!
//! The file holds 15 sets of [`Primes`]: sets 0 to 6 belong to validators
//! v1 to v7 in the network key ceremony, set 7 to the user and sets 8 to 14
//! to v1 to v7 in the user's auxiliary-info run. The two runs use different
//! party sets, so no party reuses a set across them. Test primes only: they
//! are public, so a key made with them protects nothing.
//!
//! Ignored by default, because finding 60 safe primes takes minutes:
//!
//! ```text
//! OIC_REGENERATE_PRIMES=1 cargo test -p oic-crypto-provider-cggmp24-secp256k1 \
//!     --test prime_fixture -- --ignored
//! ```

use oic_crypto_provider_cggmp24_secp256k1::Primes;
use rand_core::OsRng;

/// Number of prime sets in the fixture.
const SETS: usize = 15;

#[test]
#[ignore = "finds 60 safe primes of 1536 bits (minutes); set OIC_REGENERATE_PRIMES=1 to write the file"]
fn regenerate_user_prime_fixture() {
    if std::env::var("OIC_REGENERATE_PRIMES").as_deref() != Ok("1") {
        return;
    }
    let sets: Vec<Primes> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..SETS)
            .map(|_| scope.spawn(|| Primes::generate(&mut OsRng)))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("prime generation thread"))
            .collect()
    });
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/primes-128-user.json"
    );
    std::fs::write(path, serde_json::to_string(&sets).expect("encode primes"))
        .expect("write fixture");
}
