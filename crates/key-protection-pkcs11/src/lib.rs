//! PKCS#11 key protection (RFC 0001 §7.1: "an HSM may protect wrapping
//! keys"). A [`Pkcs11KeyProtection`] seals and opens bytes with an AES-256
//! key that lives in a PKCS#11 token and never leaves it: encryption and
//! decryption run inside the token (`CKM_AES_GCM`), and the key is generated
//! there with `CKA_SENSITIVE = true` and `CKA_EXTRACTABLE = false`.
//!
//! **Not audited; never use with real funds.** It is tested against SoftHSM2,
//! a software token that keeps its keys in files on the same machine. SoftHSM2
//! proves that the code drives a real PKCS#11 module correctly; it gives none
//! of a hardware token's protection. No hardware HSM has been exercised.
//!
//! # How to use it
//!
//! 1. Initialize a token with your HSM's own tools (for SoftHSM2:
//!    `softhsm2-util --init-token --free --label node-0 --so-pin … --pin …`).
//!    Put the user PIN in a file only its owner can read (mode 0600).
//! 2. Describe the key with [`Pkcs11Config::with_pin_file`]: the module path
//!    (for SoftHSM2 on Debian, `/usr/lib/softhsm/libsofthsm2.so`), the token
//!    label, a key label, and the PIN file.
//! 3. Once, at provisioning: [`Pkcs11KeyProtection::generate`] creates the
//!    key in the token. It refuses (`Conflict`) a label that already exists.
//! 4. At every start: [`Pkcs11KeyProtection::open`] finds the key and
//!    refuses one that is, or ever was, extractable or not sensitive
//!    (`CKA_NEVER_EXTRACTABLE`, `CKA_ALWAYS_SENSITIVE`), so a key imported in
//!    the clear or exported before is not accepted.
//! 5. Use it as an [`oic_at_rest::KeyProtection`]:
//!    - Class C stores: `oic_at_rest::AtRestKey::protected(Arc::new(p))`.
//!    - Signer shares: `FrostEd25519Provider::with_key_protection(participant, Arc::new(p), rng)`
//!      (and the same constructor on the cggmp24 and development providers).
//!
//! Sealed format: `"OICP11G1" ‖ IV (12 bytes, random) ‖ ciphertext ‖ tag (16 bytes)`,
//! with the caller's AAD authenticated by GCM. IVs are random, so one key
//! must seal fewer than 2^32 records (NIST SP 800-38D §8.3).
//!
//! The module is loaded and `C_Initialize`d once per process and path, and
//! several handles in one process share it. It is finalized and initialized
//! again only while looking for a token and only when no handle of this
//! process holds a session on it; see `login`.

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error as P11Error, RvError};
use cryptoki::mechanism::aead::GcmParams;
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;
use oic_at_rest::KeyProtection;
use oic_domain_types::{ErrorCode, OicError, OicResult};
use parking_lot::Mutex;
use rand::RngCore as _;
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use zeroize::Zeroizing;

/// Leading bytes of every record a [`Pkcs11KeyProtection`] seals.
pub const MAGIC: &[u8; 8] = b"OICP11G1";
const IV_LEN: usize = 12;
const TAG_LEN: usize = 16;
const KEY_BYTES: u64 = 32;

/// Where a token key is and how to log in to its token.
///
/// Build it with [`Pkcs11Config::with_pin_file`] (production) or fill the
/// fields directly (tests). `Debug` never prints the PIN.
#[derive(Clone)]
pub struct Pkcs11Config {
    /// Path of the token's PKCS#11 module, such as `/usr/lib/softhsm/libsofthsm2.so`.
    pub module: PathBuf,
    /// `CKA_LABEL` of the token (`CK_TOKEN_INFO.label`), unique among the module's slots.
    pub token_label: String,
    /// `CKA_LABEL` of the AES key inside the token.
    pub key_label: String,
    /// The token's user PIN, wiped on drop.
    pub user_pin: Zeroizing<String>,
}

impl std::fmt::Debug for Pkcs11Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkcs11Config")
            .field("module", &self.module)
            .field("token_label", &self.token_label)
            .field("key_label", &self.key_label)
            .field("user_pin", &"[REDACTED]")
            .finish()
    }
}

impl Pkcs11Config {
    /// A configuration whose user PIN is the content of `pin_file` (one
    /// trailing newline is ignored). Refuses (`InvalidRequest`) a PIN file
    /// that group or other may access, or one that is empty.
    pub fn with_pin_file(module: impl Into<PathBuf>, token_label: impl Into<String>, key_label: impl Into<String>, pin_file: &Path) -> OicResult<Self> {
        let metadata = std::fs::metadata(pin_file).map_err(|e| OicError::invalid_request(format!("PKCS#11 PIN file unreadable: {}", e.kind())))?;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(OicError::invalid_request("PKCS#11 PIN file must not be readable by group or other"));
        }
        let bytes = Zeroizing::new(std::fs::read(pin_file).map_err(|e| OicError::invalid_request(format!("PKCS#11 PIN file unreadable: {}", e.kind())))?);
        let text = std::str::from_utf8(&bytes).map_err(|_| OicError::invalid_request("PKCS#11 PIN file is not UTF-8"))?;
        let pin = text.strip_suffix('\n').unwrap_or(text);
        if pin.is_empty() {
            return Err(OicError::invalid_request("PKCS#11 PIN file is empty"));
        }
        Ok(Self { module: module.into(), token_label: token_label.into(), key_label: key_label.into(), user_pin: Zeroizing::new(pin.to_owned()) })
    }
}

/// An AES-256-GCM key inside a PKCS#11 token, used through one logged-in
/// session. Implements [`oic_at_rest::KeyProtection`]; see the crate docs.
pub struct Pkcs11KeyProtection {
    session: Mutex<Session>,
    key: ObjectHandle,
    description: String,
    // Declared after `session` so the session closes before the lease drops.
    _lease: Arc<()>,
}

fn p11(what: &str) -> impl Fn(P11Error) -> OicError + '_ {
    move |e| OicError::internal(format!("PKCS#11 {what} failed: {e}"))
}

/// A loaded module and the lease every session on it holds.
struct Module {
    pkcs11: Pkcs11,
    lease: Arc<()>,
    /// True when this crate's `C_Initialize` succeeded; false when other
    /// code in the process had initialized the module first and owns it.
    owned: bool,
}

fn modules() -> &'static Mutex<BTreeMap<PathBuf, Module>> {
    static MODULES: OnceLock<Mutex<BTreeMap<PathBuf, Module>>> = OnceLock::new();
    MODULES.get_or_init(Default::default)
}

/// `C_Initialize`; true when this call initialized the module, false when
/// it already was.
fn initialize(pkcs11: &Pkcs11) -> OicResult<bool> {
    match pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
        Ok(()) => Ok(true),
        Err(P11Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => Ok(false),
        Err(e) => Err(p11("C_Initialize")(e)),
    }
}

/// The module at `path`, loaded and initialized once per process, and a
/// lease on it. Keep the lease as long as any session on the module.
fn module(path: &Path) -> OicResult<(Pkcs11, Arc<()>)> {
    let mut modules = modules().lock();
    if let Some(module) = modules.get(path) {
        return Ok((module.pkcs11.clone(), module.lease.clone()));
    }
    let pkcs11 = Pkcs11::new(path).map_err(|e| OicError::invalid_request(format!("PKCS#11 module {} did not load: {e}", path.display())))?;
    let owned = initialize(&pkcs11)?;
    let lease = Arc::new(());
    modules.insert(path.to_path_buf(), Module { pkcs11: pkcs11.clone(), lease: lease.clone(), owned });
    Ok((pkcs11, lease))
}

/// Finalize and initialize the module at `path` again, so that it reads
/// its tokens afresh, when `lease` is the only lease outside the module
/// table. Leaves the module alone when another handle of this process
/// holds a lease (its sessions would not survive) or when other code in the
/// process initialized the module.
fn reinitialize(path: &Path, lease: &Arc<()>) -> OicResult<()> {
    let modules = modules().lock();
    let Some(module) = modules.get(path) else { return Ok(()) };
    if !module.owned || Arc::strong_count(lease) != 2 {
        return Ok(());
    }
    module.pkcs11.clone().finalize().map_err(p11("C_Finalize"))?;
    initialize(&module.pkcs11)?;
    Ok(())
}

fn slots_labelled(pkcs11: &Pkcs11, label: &str) -> OicResult<Vec<cryptoki::slot::Slot>> {
    let mut matching = Vec::new();
    for slot in pkcs11.get_slots_with_initialized_token().map_err(p11("C_GetSlotList"))? {
        if pkcs11.get_token_info(slot).map_err(p11("C_GetTokenInfo"))?.label() == label {
            matching.push(slot);
        }
    }
    Ok(matching)
}

/// Open a read-write session on the one token labelled `config.token_label`
/// and log in as its user. Returns the session and the module lease to keep
/// with it.
fn login(config: &Pkcs11Config) -> OicResult<(Session, Arc<()>)> {
    let (module, lease) = module(&config.module)?;
    // How to cope with a file-backed token (SoftHSM2) that other processes
    // are logging in to: SoftHSM2 reads its token directory only in
    // C_Initialize, and every C_Login rewrites the token's `token.object`.
    // A process that initializes during a rewrite can skip the token for
    // the life of that initialization (so scanning again never finds it),
    // fail C_GetTokenInfo with CKR_GENERAL_ERROR, or read no user PIN
    // (CKR_USER_PIN_NOT_INITIALIZED). So, after such a transient failure,
    // finalize and initialize the module again (only when no other handle of
    // this process has a session on it) and try again, for up to about 5 s,
    // before answering with the last failure. A refused PIN is never retried.
    // A real HSM succeeds on the first attempt.
    // Verify: cargo test -p oic-key-protection-pkcs11 --test softhsm_processes
    let mut attempt = 0;
    loop {
        match login_once(config, &module) {
            Ok(session) => return Ok((session, lease)),
            Err(Attempt::Final(e)) => return Err(e),
            Err(Attempt::Transient(e)) if attempt == 20 => return Err(e),
            Err(Attempt::Transient(_)) => {}
        }
        attempt += 1;
        std::thread::sleep(std::time::Duration::from_millis(250));
        reinitialize(&config.module, &lease)?;
    }
}

/// Why one login attempt failed: worth another attempt after reading the
/// token directory again, or not.
enum Attempt {
    Transient(OicError),
    Final(OicError),
}

fn login_once(config: &Pkcs11Config, module: &Pkcs11) -> Result<Session, Attempt> {
    let slot = match slots_labelled(module, &config.token_label).map_err(Attempt::Transient)?.as_slice() {
        [slot] => *slot,
        [] => return Err(Attempt::Transient(OicError::new(ErrorCode::NotFound, format!("no PKCS#11 token labelled {:?}", config.token_label)))),
        _ => return Err(Attempt::Final(OicError::invalid_request(format!("more than one PKCS#11 token labelled {:?}", config.token_label)))),
    };
    let session = module.open_rw_session(slot).map_err(|e| Attempt::Transient(p11("C_OpenSession")(e)))?;
    let pin = AuthPin::from(config.user_pin.as_str().to_owned());
    match session.login(UserType::User, Some(&pin)) {
        // The login state is shared by every session of this process on the token.
        Ok(()) | Err(P11Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => Ok(session),
        Err(P11Error::Pkcs11(RvError::PinIncorrect | RvError::PinInvalid | RvError::PinLenRange, _)) => {
            Err(Attempt::Final(OicError::invalid_request(format!("PKCS#11 login to token {:?} refused the PIN", config.token_label))))
        }
        Err(e @ P11Error::Pkcs11(RvError::UserPinNotInitialized | RvError::GeneralError, _)) => Err(Attempt::Transient(p11("C_Login")(e))),
        Err(e) => Err(Attempt::Final(p11("C_Login")(e))),
    }
}

fn key_template(label: &str) -> Vec<Attribute> {
    vec![Attribute::Class(ObjectClass::SECRET_KEY), Attribute::KeyType(KeyType::AES), Attribute::Label(label.as_bytes().to_vec()), Attribute::Token(true)]
}

fn description(config: &Pkcs11Config) -> String {
    format!("pkcs11:token={};key={}", config.token_label, config.key_label)
}

impl Pkcs11KeyProtection {
    /// Generate a new AES-256 key labelled `config.key_label` inside the
    /// token, then open it. The key is persistent (`CKA_TOKEN`), private,
    /// sensitive, not extractable, and usable only to encrypt and decrypt.
    /// Refuses (`Conflict`) when the token already holds a key with that label.
    pub fn generate(config: &Pkcs11Config) -> OicResult<Self> {
        let (session, lease) = login(config)?;
        if !session.find_objects(&key_template(&config.key_label)).map_err(p11("C_FindObjects"))?.is_empty() {
            return Err(OicError::new(ErrorCode::Conflict, format!("token {:?} already holds a key labelled {:?}", config.token_label, config.key_label)));
        }
        let mut template = key_template(&config.key_label);
        template.extend([
            Attribute::ValueLen(KEY_BYTES.into()),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Encrypt(true),
            Attribute::Decrypt(true),
            Attribute::Wrap(false),
            Attribute::Unwrap(false),
            Attribute::Sign(false),
            Attribute::Verify(false),
            Attribute::Derive(false),
        ]);
        session.generate_key(&Mechanism::AesKeyGen, &template).map_err(p11("C_GenerateKey"))?;
        drop(session);
        drop(lease);
        Self::open(config)
    }

    /// Find the key labelled `config.key_label` and check that it can never
    /// have left the token: AES, 32 bytes, `CKA_SENSITIVE` and
    /// `CKA_ALWAYS_SENSITIVE` true, `CKA_EXTRACTABLE` false and
    /// `CKA_NEVER_EXTRACTABLE` true, and allowed to encrypt and decrypt.
    /// Errors: `NotFound` (no token or key), `InvalidRequest` (PIN refused,
    /// several keys with the label, or a key that fails the checks).
    pub fn open(config: &Pkcs11Config) -> OicResult<Self> {
        let (session, lease) = login(config)?;
        let key = match session.find_objects(&key_template(&config.key_label)).map_err(p11("C_FindObjects"))?.as_slice() {
            [key] => *key,
            [] => return Err(OicError::new(ErrorCode::NotFound, format!("token {:?} holds no AES key labelled {:?}", config.token_label, config.key_label))),
            _ => return Err(OicError::invalid_request(format!("token {:?} holds several keys labelled {:?}", config.token_label, config.key_label))),
        };
        let wanted = [
            AttributeType::Sensitive,
            AttributeType::AlwaysSensitive,
            AttributeType::Extractable,
            AttributeType::NeverExtractable,
            AttributeType::Encrypt,
            AttributeType::Decrypt,
            AttributeType::ValueLen,
        ];
        let mut ok = BTreeMap::new();
        for attribute in session.get_attributes(key, &wanted).map_err(p11("C_GetAttributeValue"))? {
            let (name, good) = match attribute {
                Attribute::Sensitive(v) => ("CKA_SENSITIVE", v),
                Attribute::AlwaysSensitive(v) => ("CKA_ALWAYS_SENSITIVE", v),
                Attribute::Extractable(v) => ("CKA_EXTRACTABLE", !v),
                Attribute::NeverExtractable(v) => ("CKA_NEVER_EXTRACTABLE", v),
                Attribute::Encrypt(v) => ("CKA_ENCRYPT", v),
                Attribute::Decrypt(v) => ("CKA_DECRYPT", v),
                Attribute::ValueLen(v) => ("CKA_VALUE_LEN", u64::from(v) == KEY_BYTES),
                _ => continue,
            };
            ok.insert(name, good);
        }
        let failed: Vec<&str> = ["CKA_SENSITIVE", "CKA_ALWAYS_SENSITIVE", "CKA_EXTRACTABLE", "CKA_NEVER_EXTRACTABLE", "CKA_ENCRYPT", "CKA_DECRYPT", "CKA_VALUE_LEN"]
            .into_iter()
            .filter(|name| ok.get(name) != Some(&true))
            .collect();
        if !failed.is_empty() {
            return Err(OicError::invalid_request(format!(
                "key {:?} in token {:?} could leave the token or is not an AES-256 encryption key (failed: {})",
                config.key_label,
                config.token_label,
                failed.join(", ")
            )));
        }
        Ok(Self { session: Mutex::new(session), key, description: description(config), _lease: lease })
    }
}

impl Pkcs11KeyProtection {
    /// Whether the token still seals and opens a probe under this key.
    fn round_trips(&self) -> bool {
        const PROBE: &[u8] = b"OIC/PKCS11/round-trip-probe";
        let Ok(sealed) = self.seal(PROBE, PROBE) else { return false };
        let Some(rest) = sealed.strip_prefix(MAGIC.as_slice()) else { return false };
        let (iv, ciphertext) = rest.split_at(IV_LEN);
        let mut iv: [u8; IV_LEN] = iv.try_into().expect("sealed records start with the IV");
        let Ok(params) = GcmParams::new(&mut iv, PROBE, (TAG_LEN as u64 * 8).into()) else { return false };
        let opened = self.session.lock().decrypt(&Mechanism::AesGcm(params), self.key, ciphertext);
        opened.is_ok_and(|plain| plain == PROBE)
    }
}

impl KeyProtection for Pkcs11KeyProtection {
    fn describe(&self) -> String {
        self.description.clone()
    }

    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> OicResult<Vec<u8>> {
        let mut iv = [0u8; IV_LEN];
        rand::rngs::OsRng.fill_bytes(&mut iv);
        let mut params_iv = iv;
        let params = GcmParams::new(&mut params_iv, aad, (TAG_LEN as u64 * 8).into()).map_err(p11("GCM parameters"))?;
        let ciphertext = self.session.lock().encrypt(&Mechanism::AesGcm(params), self.key, plaintext).map_err(p11("C_Encrypt"))?;
        if ciphertext.len() != plaintext.len() + TAG_LEN {
            return Err(OicError::internal("PKCS#11 C_Encrypt returned an unexpected AES-GCM length"));
        }
        Ok([MAGIC.as_slice(), &iv, &ciphertext].concat())
    }

    fn open(&self, aad: &[u8], sealed: &[u8]) -> OicResult<Zeroizing<Vec<u8>>> {
        let refused = || OicError::new(ErrorCode::RecoveryRequired, format!("record does not open with {} and this context", self.description));
        let rest = sealed.strip_prefix(MAGIC.as_slice()).ok_or_else(refused)?;
        if rest.len() < IV_LEN + TAG_LEN {
            return Err(refused());
        }
        let (iv, ciphertext) = rest.split_at(IV_LEN);
        let iv: [u8; IV_LEN] = iv.try_into().map_err(|_| refused())?;
        // Only a ciphertext the token rejects means "does not open"; any
        // other failure (session, device, token removed) is operational and
        // must not be mistaken for a record that does not authenticate.
        //
        // SoftHSM2 reports a failed AES-GCM tag check as CKR_GENERAL_ERROR,
        // which a failing device also returns. A tampered record fails every
        // time while the token works; a device fault does not. So after
        // CKR_GENERAL_ERROR the token must round-trip a probe and the record
        // is decrypted again, and only a record that fails all
        // `DECRYPT_ATTEMPTS` decrypts, each after a successful probe, does
        // not open. A probe that fails, or any other error, is operational.
        const DECRYPT_ATTEMPTS: usize = 3;
        let mut attempt = 0;
        loop {
            let mut iv_copy = iv;
            let params = GcmParams::new(&mut iv_copy, aad, (TAG_LEN as u64 * 8).into()).map_err(p11("GCM parameters"))?;
            let result = self.session.lock().decrypt(&Mechanism::AesGcm(params), self.key, ciphertext);
            match result {
                Ok(plain) => return Ok(Zeroizing::new(plain)),
                Err(P11Error::Pkcs11(RvError::EncryptedDataInvalid | RvError::EncryptedDataLenRange, _)) => return Err(refused()),
                Err(P11Error::Pkcs11(RvError::GeneralError, _)) if self.round_trips() => {
                    attempt += 1;
                    if attempt == DECRYPT_ATTEMPTS {
                        return Err(refused());
                    }
                }
                Err(other) => return Err(OicError::new(ErrorCode::AuthorityUnavailable, format!("PKCS#11 C_Decrypt failed: {other}"))),
            }
        }
    }
}
