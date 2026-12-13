//! The PKCS#11 backend against a real PKCS#11 module: SoftHSM2.
//!
//! Requires SoftHSM2 (`apt-get install softhsm2`, done by `.agents/setup`).
//! The tests fail, rather than skip, when its module is missing; set
//! `OIC_PKCS11_MODULE` to use a module at another path. Every token lives in
//! a temporary directory named by `SOFTHSM2_CONF`, so the machine's own
//! SoftHSM2 tokens are never touched.
//!
//! SoftHSM2 is a software token: these tests show the code drives PKCS#11
//! correctly, not that any key is protected by hardware.

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass};
use cryptoki::session::UserType;
use cryptoki::types::AuthPin;
use oic_at_rest::{AtRestKey, KeyProtection};
use oic_authorization_state::{AuthorityStore as _, FileAuthorityStore};
use oic_crypto_provider::{CryptoProvider as _, KeygenCeremony};
use oic_crypto_provider_frost_ed25519::{run_dkg, FrostEd25519Provider};
use oic_domain_types::*;
use oic_key_protection_pkcs11::{Pkcs11Config, Pkcs11KeyProtection, MAGIC};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use zeroize::Zeroizing;

const SO_PIN: &str = "so-pin-5678";
const USER_PIN: &str = "user-pin-1234";

struct SoftHsm {
    module: PathBuf,
    /// Kept alive for the whole run: dropping it would `C_Finalize` the module.
    context: Pkcs11,
    _dir: tempfile::TempDir,
}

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

/// One SoftHSM2 instance per test binary, with its token directory in a
/// temporary directory. `SOFTHSM2_CONF` must be set before the module's first
/// `C_Initialize`, which happens here.
fn softhsm() -> &'static SoftHsm {
    static HSM: OnceLock<SoftHsm> = OnceLock::new();
    HSM.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let tokens = dir.path().join("tokens");
        std::fs::create_dir(&tokens).unwrap();
        let conf = dir.path().join("softhsm2.conf");
        std::fs::write(&conf, format!("directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n", tokens.display())).unwrap();
        std::env::set_var("SOFTHSM2_CONF", &conf);
        let module = module_path();
        let context = Pkcs11::new(&module).unwrap();
        context.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)).unwrap();
        SoftHsm { module, context, _dir: dir }
    })
}

/// Initialize a fresh token labelled `label` and return a configuration for
/// a key labelled `key_label` in it.
fn token(label: &str, key_label: &str) -> Pkcs11Config {
    static INIT: Mutex<()> = Mutex::new(());
    let _guard = INIT.lock().unwrap();
    let hsm = softhsm();
    let initialized = hsm.context.get_slots_with_initialized_token().unwrap();
    let free = hsm.context.get_slots_with_token().unwrap().into_iter().find(|s| !initialized.contains(s)).expect("SoftHSM2 offers a free slot");
    hsm.context.init_token(free, &AuthPin::from(SO_PIN.to_owned()), label).unwrap();
    let slot = hsm
        .context
        .get_slots_with_initialized_token()
        .unwrap()
        .into_iter()
        .find(|s| hsm.context.get_token_info(*s).unwrap().label() == label)
        .unwrap();
    let session = hsm.context.open_rw_session(slot).unwrap();
    session.login(UserType::So, Some(&AuthPin::from(SO_PIN.to_owned()))).unwrap();
    session.init_pin(&AuthPin::from(USER_PIN.to_owned())).unwrap();
    session.logout().unwrap();
    cfg(label, key_label)
}

fn cfg(label: &str, key_label: &str) -> Pkcs11Config {
    Pkcs11Config { module: softhsm().module.clone(), token_label: label.into(), key_label: key_label.into(), user_pin: Zeroizing::new(USER_PIN.into()) }
}

/// A user session on `config`'s token, opened directly through cryptoki, to
/// inspect and attack the key from outside the crate under test.
fn raw_session(config: &Pkcs11Config) -> cryptoki::session::Session {
    let hsm = softhsm();
    let slot = hsm
        .context
        .get_slots_with_initialized_token()
        .unwrap()
        .into_iter()
        .find(|s| hsm.context.get_token_info(*s).unwrap().label() == config.token_label)
        .unwrap();
    let session = hsm.context.open_rw_session(slot).unwrap();
    match session.login(UserType::User, Some(&AuthPin::from(USER_PIN.to_owned()))) {
        Ok(()) | Err(cryptoki::error::Error::Pkcs11(cryptoki::error::RvError::UserAlreadyLoggedIn, _)) => {}
        Err(e) => panic!("login: {e}"),
    }
    session
}

fn key_handle(session: &cryptoki::session::Session, label: &str) -> cryptoki::object::ObjectHandle {
    let found = session
        .find_objects(&[Attribute::Class(ObjectClass::SECRET_KEY), Attribute::Label(label.as_bytes().to_vec())])
        .unwrap();
    assert_eq!(found.len(), 1);
    found[0]
}

#[test]
fn generated_key_is_never_extractable_and_the_token_refuses_to_export_it() {
    let config = token("never-leaves", "share-sealing");
    let protection = Pkcs11KeyProtection::generate(&config).unwrap();
    assert_eq!(protection.describe(), "pkcs11:token=never-leaves;key=share-sealing");

    let session = raw_session(&config);
    let key = key_handle(&session, "share-sealing");
    let attributes = session
        .get_attributes(key, &[AttributeType::Sensitive, AttributeType::Extractable, AttributeType::NeverExtractable, AttributeType::AlwaysSensitive, AttributeType::Token])
        .unwrap();
    for expected in [Attribute::Sensitive(true), Attribute::Extractable(false), Attribute::NeverExtractable(true), Attribute::AlwaysSensitive(true), Attribute::Token(true)] {
        assert!(attributes.contains(&expected), "{expected:?} missing from {attributes:?}");
    }
    // The key value cannot be read...
    let value = session.get_attributes(key, &[AttributeType::Value]);
    assert!(!matches!(value, Ok(ref attrs) if attrs.iter().any(|a| matches!(a, Attribute::Value(_)))), "CKA_VALUE was readable: {value:?}");
    // ...nor wrapped out under another token key...
    let wrapping = session
        .generate_key(
            &Mechanism::AesKeyGen,
            &[Attribute::ValueLen(32.into()), Attribute::Token(false), Attribute::Wrap(true), Attribute::Label(b"attacker-wrap".to_vec())],
        )
        .unwrap();
    assert!(session.wrap_key(&Mechanism::AesKeyWrapPad, wrapping, key).is_err(), "the token wrapped a non-extractable key");
    // ...nor made extractable again.
    assert!(session.update_attributes(key, &[Attribute::Extractable(true)]).is_err(), "CKA_EXTRACTABLE was raised back to true");
    assert!(session.update_attributes(key, &[Attribute::Sensitive(false)]).is_err(), "CKA_SENSITIVE was lowered");
}

#[test]
fn seal_and_open_run_in_the_token_bind_the_aad_and_refuse_other_keys() {
    let config = token("seal-open", "at-rest");
    let protection = Pkcs11KeyProtection::generate(&config).unwrap();
    let secret = b"key share 0123456789abcdef";
    let sealed = protection.seal(b"context-a", secret).unwrap();
    assert!(sealed.starts_with(MAGIC));
    assert_eq!(sealed.len(), MAGIC.len() + 12 + secret.len() + 16);
    assert!(!sealed.windows(secret.len()).any(|w| w == secret));
    assert_ne!(sealed, protection.seal(b"context-a", secret).unwrap(), "IV must be fresh per record");
    assert_eq!(&protection.open(b"context-a", &sealed).unwrap()[..], secret);
    // A record the token decrypts and rejects is never opened. SoftHSM2
    // answers a failed tag with CKR_GENERAL_ERROR, which a device fault also
    // returns, so it is reported as unavailable rather than as a record that
    // does not authenticate; a token that says CKR_ENCRYPTED_DATA_INVALID
    // gives RecoveryRequired.
    let not_opened = |code: ErrorCode| matches!(code, ErrorCode::RecoveryRequired | ErrorCode::AuthorityUnavailable);
    assert!(not_opened(protection.open(b"context-b", &sealed).unwrap_err().code));
    let mut foreign = sealed.clone();
    foreign[0] ^= 1;
    assert_eq!(protection.open(b"context-a", &foreign).unwrap_err().code, ErrorCode::RecoveryRequired, "not this format");
    for position in [MAGIC.len(), MAGIC.len() + 12, sealed.len() - 1] {
        let mut tampered = sealed.clone();
        tampered[position] ^= 1;
        assert!(not_opened(protection.open(b"context-a", &tampered).unwrap_err().code), "byte {position}");
    }
    assert!(protection.open(b"context-a", &sealed[..MAGIC.len() + 12 + 15]).is_err());

    // A fresh handle on the same persistent key opens it (as after a restart).
    let reopened = Pkcs11KeyProtection::open(&config).unwrap();
    assert_eq!(&reopened.open(b"context-a", &sealed).unwrap()[..], secret);
    // Another token key, even in the same token, does not.
    let other = Pkcs11KeyProtection::generate(&cfg(&config.token_label, "other-key")).unwrap();
    assert!(not_opened(other.open(b"context-a", &sealed).unwrap_err().code));

    // Decryption really happens in the token: the same AES-GCM decrypt through
    // a raw session with the key handle yields the plaintext.
    let session = raw_session(&config);
    let key = key_handle(&session, "at-rest");
    let mut iv: [u8; 12] = sealed[MAGIC.len()..MAGIC.len() + 12].try_into().unwrap();
    let params = cryptoki::mechanism::aead::GcmParams::new(&mut iv, b"context-a", 128.into()).unwrap();
    assert_eq!(session.decrypt(&Mechanism::AesGcm(params), key, &sealed[MAGIC.len() + 12..]).unwrap(), secret);
}

#[test]
fn open_refuses_keys_that_were_ever_extractable_or_imported_in_the_clear() {
    let config = token("weak-keys", "unused");
    let session = raw_session(&config);
    // Generated in the token but extractable.
    session
        .generate_key(
            &Mechanism::AesKeyGen,
            &[
                Attribute::ValueLen(32.into()),
                Attribute::Token(true),
                Attribute::Private(true),
                Attribute::Sensitive(true),
                Attribute::Extractable(true),
                Attribute::Encrypt(true),
                Attribute::Decrypt(true),
                Attribute::Label(b"extractable".to_vec()),
            ],
        )
        .unwrap();
    let error = Pkcs11KeyProtection::open(&cfg(&config.token_label, "extractable")).err().unwrap();
    assert_eq!(error.code, ErrorCode::InvalidRequest);
    assert!(error.detail.contains("CKA_EXTRACTABLE") && error.detail.contains("CKA_NEVER_EXTRACTABLE"), "{}", error.detail);
    // Made non-extractable later: CKA_NEVER_EXTRACTABLE stays false, so still refused.
    let extractable = key_handle(&session, "extractable");
    session.update_attributes(extractable, &[Attribute::Extractable(false)]).unwrap();
    let error = Pkcs11KeyProtection::open(&cfg(&config.token_label, "extractable")).err().unwrap();
    assert!(error.detail.contains("CKA_NEVER_EXTRACTABLE") && !error.detail.contains("CKA_EXTRACTABLE,"), "{}", error.detail);
    // Imported in the clear: CKA_ALWAYS_SENSITIVE and CKA_NEVER_EXTRACTABLE are false.
    session
        .create_object(&[
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(KeyType::AES),
            Attribute::Value(vec![7; 32]),
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Encrypt(true),
            Attribute::Decrypt(true),
            Attribute::Label(b"imported".to_vec()),
        ])
        .unwrap();
    let error = Pkcs11KeyProtection::open(&cfg(&config.token_label, "imported")).err().unwrap();
    assert!(error.detail.contains("CKA_ALWAYS_SENSITIVE") && error.detail.contains("CKA_NEVER_EXTRACTABLE"), "{}", error.detail);
}

#[test]
fn generate_and_open_refuse_wrong_tokens_pins_labels_and_pin_files() {
    let config = token("refusals", "k");
    Pkcs11KeyProtection::generate(&config).unwrap();
    assert_eq!(Pkcs11KeyProtection::generate(&config).err().unwrap().code, ErrorCode::Conflict);
    assert_eq!(Pkcs11KeyProtection::open(&cfg(&config.token_label, "absent")).err().unwrap().code, ErrorCode::NotFound);
    assert_eq!(Pkcs11KeyProtection::open(&cfg("no-such-token", "k")).err().unwrap().code, ErrorCode::NotFound);
    // A wrong PIN is refused. (Run on its own token: a refused login does not
    // log out a session another test holds on another token.)
    let wrong = token("wrong-pin", "k");
    let error = Pkcs11KeyProtection::open(&Pkcs11Config { user_pin: Zeroizing::new("not-the-pin".into()), ..wrong }).err().unwrap();
    assert_eq!(error.code, ErrorCode::InvalidRequest, "{}", error.detail);

    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let pin = dir.path().join("pin");
    std::fs::write(&pin, format!("{USER_PIN}\n")).unwrap();
    std::fs::set_permissions(&pin, std::fs::Permissions::from_mode(0o600)).unwrap();
    let from_file = Pkcs11Config::with_pin_file(softhsm().module.clone(), "refusals", "k", &pin).unwrap();
    assert_eq!(from_file.user_pin.as_str(), USER_PIN);
    assert!(!format!("{from_file:?}").contains(USER_PIN));
    Pkcs11KeyProtection::open(&from_file).unwrap();
    std::fs::set_permissions(&pin, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(Pkcs11Config::with_pin_file(softhsm().module.clone(), "refusals", "k", &pin).unwrap_err().code, ErrorCode::InvalidRequest);
}

/// Class C stores: an authority snapshot sealed through the token key.
#[test]
fn authority_store_seals_its_snapshot_with_a_token_key() {
    let config = token("authority", "at-rest");
    let key = || AtRestKey::protected(Arc::new(Pkcs11KeyProtection::open(&config).unwrap()));
    Pkcs11KeyProtection::generate(&config).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("authority.state");
    let store = FileAuthorityStore::open_sealed(&path, None, key()).unwrap();
    store.transact(|s| { s.fence_token = 41; Ok(()) }).unwrap();
    drop(store);
    let bytes = std::fs::read(&path).unwrap();
    assert!(bytes.starts_with(oic_at_rest::PROTECTED_MAGIC));
    assert_eq!(&bytes[oic_at_rest::PROTECTED_MAGIC.len()..][..MAGIC.len()], MAGIC);
    assert_eq!(FileAuthorityStore::open_sealed(&path, None, key()).unwrap().read(|s| s.fence_token).unwrap(), 41);
    // A software key does not open it, and the token key does not open a software-sealed store.
    assert_eq!(FileAuthorityStore::open_sealed(&path, None, AtRestKey::from_bytes([1; 32])).err().unwrap().code, ErrorCode::RecoveryRequired);
    let software = dir.path().join("software.state");
    FileAuthorityStore::open_sealed(&software, None, AtRestKey::from_bytes([1; 32])).unwrap().transact(|s| { s.fence_token = 1; Ok(()) }).unwrap();
    assert_eq!(FileAuthorityStore::open_sealed(&software, None, key()).err().unwrap().code, ErrorCode::RecoveryRequired);
}

/// Signer shares: a FROST 2-of-3 DKG whose shares are sealed by each
/// participant's own token key, reloaded by fresh provider instances.
#[test]
fn frost_shares_are_sealed_by_each_participants_token_key() {
    let participants = ["p1", "p2", "p3"];
    let configs: Vec<Pkcs11Config> = participants.iter().map(|p| token(&format!("signer-{p}"), "share-sealing")).collect();
    for config in &configs {
        Pkcs11KeyProtection::generate(config).unwrap();
    }
    let provider = |i: usize| {
        let protection: Arc<dyn KeyProtection> = Arc::new(Pkcs11KeyProtection::open(&configs[i]).unwrap());
        FrostEd25519Provider::with_key_protection(ParticipantId::unchecked(participants[i]), protection, Box::new(rand::rngs::OsRng)).unwrap()
    };
    let providers: Vec<FrostEd25519Provider> = (0..3).map(provider).collect();
    let ceremony = KeygenCeremony {
        key_id: KeyId::unchecked("hsm-key"),
        key_epoch: Epoch(1),
        institution_id: InstitutionId::unchecked("inst"),
        environment_id: EnvironmentId::unchecked("dev"),
        participants: participants.iter().map(|p| ParticipantId::unchecked(*p)).collect(),
        threshold: 2,
        networks: vec![NetworkId::unchecked("solana-devnet")],
        recovery_profile: "development-only".into(),
    };
    let result = run_dkg(&providers.iter().collect::<Vec<_>>(), &ceremony).unwrap();
    for (i, (participant, sealed)) in result.sealed_shares.iter().enumerate() {
        assert_eq!(participant.as_str(), participants[i]);
        assert!(sealed.as_slice().starts_with(b"OICSEAL2"), "share not sealed by the token backend");
        assert_eq!(&sealed.as_slice()[8..16], MAGIC);
        // A fresh instance over the same token key loads its own share.
        provider(i).load_share(&result.descriptor, participant, sealed).unwrap();
        // Another participant's token key does not open it.
        let other = provider((i + 1) % 3);
        assert!(other.load_share(&result.descriptor, participant, sealed).is_err());
        // Nor does a provider with a software sealing key.
        let software = FrostEd25519Provider::with_os_rng(participant.clone(), [9; 32]).unwrap();
        assert!(software.load_share(&result.descriptor, participant, sealed).is_err());
    }
}
