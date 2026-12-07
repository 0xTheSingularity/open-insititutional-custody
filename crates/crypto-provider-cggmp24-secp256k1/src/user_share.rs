//! # Super wallet user share for cggmp24 (secp256k1 ECDSA)
//!
//! **Not audited; never use with real funds.** The ad-hoc key shares below
//! are new usage of cggmp24, outside the analysis of the CGGMP24 paper; a
//! specialist cryptography review of this module and the exact cggmp24
//! release comes before any funded use.
//!
//! A user's EVM or Bitcoin key is `X_u = A_u + X_net + tau_u*G`
//! ([`oic_user_share::secp256k1::account_key`]):
//!
//! * `a_u`, held only by the user ([`UserShareKey`]); `A_u = a_u*G`.
//! * `x_net`, shared t-of-n among the validators by the network key
//!   ceremony ([`crate::run_dkg`]); `X_net` is the network key. Each scheme
//!   has its own network key, so one user has one `X_u` per scheme.
//! * `tau_u`, public ([`oic_user_share::secp256k1::public_tweak`]).
//!
//! ## Signing: cggmp24 unmodified on ad-hoc additive key shares
//!
//! The signing set is the user plus a set `T` of at least `t` validators, in
//! the order the coordinator gives. Each party's secret weight is
//!
//! | Party | Secret weight | Public share |
//! |---|---|---|
//! | User | `a_u + tau_u` | `A_u + tau_u*G` |
//! | Validator `k` in `T` | `lambda_k * x_k` | `lambda_k * X_k` |
//!
//! `lambda_k` is validator `k`'s Lagrange coefficient at zero over the
//! Shamir evaluation points of `T`. The weights sum to the discrete log of
//! `X_u`, and every public share comes from public points. Each party builds
//! the same n-of-n (non-VSS) cggmp24 key info with these public shares and
//! `X_u` as the shared key, completes its own share with
//! `KeyShare::from_parts`, and runs cggmp24's interactive signing unchanged:
//! rounds 1a, 1b, the reliability check, 2, 3 and 4. cggmp24 checks that the
//! public shares add up to `X_u` and that each party's secret matches its
//! public share. cggmp24 signs a t-of-n network key the same way: its
//! `signing_t_out_of_n` turns the signers' polynomial shares into additive
//! ones with the same Lagrange coefficients.
//!
//! Neither side signs alone. A validator refuses a session without the user
//! party (this backend has no network delegation), and the validators'
//! weights sum to `x_net`, not to the discrete log of `X_u`. The user side
//! refuses fewer than `t` validators.
//!
//! ## Auxiliary info: one run per user
//!
//! cggmp24 needs each party's Paillier key and ring-Pedersen parameters,
//! with proofs made for the other parties. The user and all `n` validators
//! run cggmp24's `aux_info_gen` once per user and network key
//! ([`crate::Cggmp24Secp256k1Provider::user_aux_start`],
//! [`Cggmp24UserSigner::aux_start`]). Its party order is the user, then the
//! committee in key-generation order ([`UserKeyView::aux_parties`]). A
//! session takes each party's entries for its signing set, in signing order.
//!
//! `KeyShare::from_parts` does not notice an auxiliary record of another
//! party set. So every record carries the scheme, network key id, key epoch,
//! root id and party list of its run, and composition refuses a record whose
//! binding is not the session's.
//!
//! Every run has an attempt number, part of its cggmp24 execution id. A
//! party refuses an attempt that is not above the last one it started, so
//! no execution id repeats. A finished record stays in use until a later
//! run finishes at that party.
//!
//! ## Call sequence
//!
//! 1. The validators run the network key ceremony for the scheme.
//! 2. The user derives `a_u` ([`UserShareKey::derive`]) and sends
//!    [`UserShareKey::register`]'s registration to every validator's
//!    [`crate::Cggmp24Secp256k1Provider::register_user`], which checks the
//!    proof of knowledge and returns the public [`UserKeyView`]. The user
//!    compares the views of several validators.
//! 3. The user builds a [`Cggmp24UserSigner`] from its key and the view, and
//!    runs the auxiliary-info ceremony with every validator
//!    ([`run_user_aux`] does it in process).
//! 4. Per payload: the validators run
//!    `CryptoProvider::start_user_signing_session`, the user runs
//!    [`Cggmp24UserSigner::start_session`] with the same session id, payload,
//!    ordered participant list, nonce slot and operation; messages move
//!    exactly as in a network-key session; each party returns its partial
//!    signature at round 4; one party aggregates.
//!
//! Before the first round-3 message, every party claims the session's
//! `(nonce slot, operation)` with `OneTimeStateLedger::claim_native_nonce`
//! and consumes its one-time record. The cggmp24 execution id
//! ([`crate::wire::user_signing_execution_id`]) binds the session id, the
//! network key, the user key, `X_u`, the nonce slot, the operation, the
//! ordered participants and the digest, so a party given any other value
//! fails at round 1, before any ledger change.
//!
//! The result is the 65-byte `r ‖ s ‖ recid` of the network-key sessions,
//! with low `s` and the recovery id that recovers `X_u`.
//!
//! ## What it does not do
//!
//! * No network delegation, rotation, escrow or agent capability (the FROST
//!   backend has them).
//! * No key refresh or resharing: cggmp24 0.7.0 has none.
//! * User records and auxiliary records live in memory only. A restarted
//!   validator registers the user again, and every party runs the
//!   auxiliary-info ceremony again with a higher attempt.
//! * The auxiliary-info run needs all `n` validators online. Signing needs
//!   only `t` of them.
//!
//! ## Related keys
//!
//! `X_u - X_net = (a_u + tau_u)*G`, and the user knows that scalar. So the
//! user can turn an ECDSA signature `(r, s)` under `X_u` on digest `z` into
//! a valid signature under `X_net` on digest `z + r*(a_u + tau_u)`, with no
//! validator involved. Nobody knows a message that hashes to that digest, so
//! a chain that hashes the message itself (Keccak-256, SHA-256d) is not
//! affected. A verifier that takes a raw 32-byte digest under `X_net` would
//! be: never let `X_net` authorize anything on a raw digest. The validators
//! cannot do the same in reverse, because they do not know `a_u`.

use crate::wire::{self, AuxMsg, Curve, Level, Suite};
use crate::worker::{Progress, Worker};
use crate::{
    fresh_rng, not_found, Cggmp24Secp256k1Provider, Primes, SessionPlan, SessionTable, BACKEND_ID,
    MAX_PARTICIPANTS, MIN_THRESHOLD, SCHEMES,
};
use cggmp24::generic_ec::serde::CurveName;
use cggmp24::generic_ec::{NonZero, Point, Scalar, SecretScalar};
use cggmp24::key_share::{
    AuxInfo, DirtyAuxInfo, DirtyIncompleteKeyShare, DirtyKeyInfo, Validate, VssSetup,
};
use cggmp24::round_based::{Incoming, MessageDestination, MessageType, Outgoing};
use cggmp24::{ExecutionId, KeyShare};
use generic_ec_zkp::polynomial::lagrange_coefficient_at_zero;
use oic_crypto_provider::*;
use oic_domain_types::*;
use oic_user_share::secp256k1::{account_key, public_tweak, UserRegistration, UserShareKey};
use parking_lot::Mutex;
use rand_chacha::ChaCha20Rng;
use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

/// `PeerMessage.protocol_version` of user-party sessions.
pub const USER_PROTOCOL_VERSION: &str = "cggmp24-secp256k1-user/1";

/// Public state of one user under one network key, identical at every
/// validator.
///
/// [`crate::Cggmp24Secp256k1Provider::register_user`] and
/// [`crate::Cggmp24Secp256k1Provider::user_view`] return it; the user builds
/// its [`Cggmp24UserSigner`] from it. Fetch it from several validators and
/// compare before trusting it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserKeyView {
    /// Scheme of the network key, and so of `X_u`.
    pub scheme: SchemeId,
    pub root_id: RootId,
    pub network_key_id: KeyId,
    pub key_epoch: Epoch,
    /// Validators, in key-generation order.
    pub committee: Vec<ParticipantId>,
    pub threshold: u16,
    /// `X_net`, 33-byte compressed SEC1.
    pub network_key: Bytes,
    /// `X_k = x_k*G` of every validator, in committee order, 33 bytes each.
    pub public_shares: Vec<Bytes>,
    /// Shamir evaluation point of every validator, in committee order,
    /// 32-byte big-endian scalars.
    pub eval_points: Vec<Bytes>,
    /// `A_u`, 33 bytes.
    pub user_point: Bytes,
    /// `X_u = A_u + X_net + tau_u*G`, 33 bytes.
    pub address_key: Bytes,
}

impl UserKeyView {
    /// `X_u` as a [`PublicKey`] of the view's scheme.
    pub fn address_public_key(&self) -> PublicKey {
        PublicKey {
            scheme: self.scheme,
            bytes: self.address_key.clone(),
        }
    }

    /// The per-user key id (`required_key_id` of this user's payloads).
    pub fn user_key_id(&self) -> UserKeyId {
        UserKeyId::new(self.root_id, self.scheme)
    }

    /// `sw-user:<root hex>`.
    pub fn user_participant(&self) -> ParticipantId {
        user_participant_id(&self.root_id)
    }

    /// Party order of the user's auxiliary-info run: the user, then the
    /// committee in key-generation order.
    pub fn aux_parties(&self) -> Vec<ParticipantId> {
        std::iter::once(self.user_participant())
            .chain(self.committee.iter().cloned())
            .collect()
    }
}

/// One message of a user's auxiliary-info run.
///
/// Deliver it unchanged to `to`, or to every other party of the run when
/// `to` is `None`, and feed it to
/// [`crate::Cggmp24Secp256k1Provider::user_aux_receive`] (validators) or
/// [`Cggmp24UserSigner::aux_receive`] (the user). `Debug` is redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct UserAuxMessage {
    pub network_key_id: KeyId,
    pub key_epoch: Epoch,
    pub root_id: RootId,
    /// Attempt number of the run; a failed run is retried with a new one.
    pub attempt: u32,
    /// The sending party (authenticated by the transport).
    pub from: ParticipantId,
    /// `None` = broadcast.
    pub to: Option<ParticipantId>,
    /// `serde_json` encoding of the cggmp24 message ([`crate::wire::encode`]).
    pub payload: Bytes,
}

impl fmt::Debug for UserAuxMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserAuxMessage([REDACTED])")
    }
}

/// What one party produced while a user's auxiliary-info run advanced.
#[derive(Debug)]
pub struct UserAuxStep {
    /// Messages to deliver, in order.
    pub outgoing: Vec<UserAuxMessage>,
    /// `true` once this party holds its auxiliary record.
    pub finished: bool,
}

// ---------------------------------------------------------------------------
// Public points of a view
// ---------------------------------------------------------------------------

fn parse_point(bytes: &[u8], what: &str) -> OicResult<NonZero<Point<Curve>>> {
    if bytes.len() != 33 {
        return Err(OicError::invalid_request(format!(
            "{what} must be a 33-byte compressed point"
        )));
    }
    let p = Point::<Curve>::from_bytes(bytes)
        .map_err(|_| OicError::invalid_request(format!("{what} is not a secp256k1 point")))?;
    NonZero::from_point(p)
        .ok_or_else(|| OicError::invalid_request(format!("{what} is the identity")))
}

fn parse_scalar(bytes: &[u8], what: &str) -> OicResult<Scalar<Curve>> {
    if bytes.len() != 32 {
        return Err(OicError::invalid_request(format!(
            "{what} must be a 32-byte scalar"
        )));
    }
    Scalar::<Curve>::from_be_bytes(bytes)
        .map_err(|_| OicError::invalid_request(format!("{what} is not below the group order")))
}

fn point_bytes(p: &Point<Curve>) -> Bytes {
    Bytes(p.to_bytes(true).as_ref().to_vec())
}

/// A view's public points, parsed and checked.
pub(crate) struct PublicState {
    /// `X_k`, in committee order.
    public_shares: Vec<NonZero<Point<Curve>>>,
    /// Shamir evaluation points, in committee order.
    eval_points: Vec<NonZero<Scalar<Curve>>>,
    /// `A_u + tau_u*G`: the user party's public share.
    user_share: NonZero<Point<Curve>>,
    tweak: Scalar<Curve>,
    address_key: NonZero<Point<Curve>>,
}

impl PublicState {
    /// Refuses (`UnsupportedCapability`) a scheme this backend does not
    /// sign; (`InvalidRequest`) a committee outside 2..=16, lists of
    /// different lengths, a threshold outside 2..=n, duplicate or user party
    /// ids in the committee, malformed points or scalars, repeated
    /// evaluation points, and `A_u + tau_u*G` equal to the identity;
    /// (`ScopeMismatch`) public shares that are not a t-of-n sharing of
    /// `X_net`, and an address key that is not `A_u + X_net + tau_u*G`.
    fn parse(view: &UserKeyView) -> OicResult<PublicState> {
        if !SCHEMES.contains(&view.scheme) {
            return Err(OicError::unsupported(format!(
                "{BACKEND_ID} signs {SCHEMES:?}, not {:?}",
                view.scheme
            )));
        }
        let n = view.committee.len();
        if !(2..=usize::from(MAX_PARTICIPANTS)).contains(&n) {
            return Err(OicError::invalid_request(format!(
                "a committee of {n} is outside 2..={MAX_PARTICIPANTS}"
            )));
        }
        if view.public_shares.len() != n || view.eval_points.len() != n {
            return Err(OicError::invalid_request(
                "committee, public shares and evaluation points differ in length",
            ));
        }
        if view.threshold < MIN_THRESHOLD || usize::from(view.threshold) > n {
            return Err(OicError::invalid_request(format!(
                "threshold {} is outside {MIN_THRESHOLD}..={n}",
                view.threshold
            )));
        }
        if view.committee.iter().collect::<BTreeSet<_>>().len() != n {
            return Err(OicError::invalid_request("committee contains duplicates"));
        }
        if let Some(p) = view.committee.iter().find(|p| is_user_participant(p)) {
            return Err(OicError::invalid_request(format!(
                "{p} is a user party; a user never holds a share of a network key"
            )));
        }
        let network_key = parse_point(view.network_key.as_slice(), "network key")?;
        let public_shares = view
            .public_shares
            .iter()
            .map(|b| parse_point(b.as_slice(), "public share"))
            .collect::<OicResult<Vec<_>>>()?;
        let mut eval_points = Vec::with_capacity(n);
        for b in &view.eval_points {
            let x = parse_scalar(b.as_slice(), "evaluation point")?;
            eval_points.push(
                NonZero::from_scalar(x)
                    .ok_or_else(|| OicError::invalid_request("an evaluation point is zero"))?,
            );
        }
        if view.eval_points.iter().collect::<BTreeSet<_>>().len() != n {
            return Err(OicError::invalid_request("evaluation points repeat"));
        }
        let info = DirtyKeyInfo::<Curve> {
            curve: CurveName::new(),
            shared_public_key: network_key,
            public_shares: public_shares.clone(),
            vss_setup: Some(VssSetup {
                min_signers: view.threshold,
                I: eval_points.clone(),
            }),
        };
        info.validate().map_err(|e| {
            OicError::scope(format!(
                "the public shares are not a sharing of the network key: {e}"
            ))
        })?;
        let tweak = parse_scalar(&public_tweak(&view.root_id)?, "public tweak")?;
        let user_point = parse_point(view.user_point.as_slice(), "user point A_u")?;
        let user_share =
            NonZero::from_point(*user_point + Point::generator() * tweak).ok_or_else(|| {
                OicError::invalid_request(
                    "A_u + tau_u*G is the identity: the user party would hold no weight",
                )
            })?;
        if account_key(&view.root_id, &view.user_point.0, &view.network_key.0)?.as_slice()
            != view.address_key.as_slice()
        {
            return Err(OicError::scope("address key is not A_u + X_net + tau_u*G"));
        }
        let address_key = parse_point(view.address_key.as_slice(), "address key")?;
        Ok(PublicState {
            public_shares,
            eval_points,
            user_share,
            tweak,
            address_key,
        })
    }
}

/// The public view of `registration` under a loaded network key.
fn view_of(
    descriptor: &KeyDescriptor,
    share: &KeyShare<Suite>,
    registration: &UserRegistration,
) -> OicResult<UserKeyView> {
    let vss = share
        .core
        .vss_setup
        .as_ref()
        .ok_or_else(|| OicError::internal("network key share has no VSS setup"))?;
    let address_key = account_key(
        &registration.root_id,
        &registration.user_point.0,
        &descriptor.public_key.bytes.0,
    )?;
    Ok(UserKeyView {
        scheme: descriptor.scheme,
        root_id: registration.root_id,
        network_key_id: descriptor.key_id.clone(),
        key_epoch: descriptor.key_epoch,
        committee: descriptor.participants.clone(),
        threshold: descriptor.threshold,
        network_key: descriptor.public_key.bytes.clone(),
        public_shares: share
            .core
            .public_shares
            .iter()
            .map(|p| point_bytes(p))
            .collect(),
        eval_points: vss
            .I
            .iter()
            .map(|x| Bytes(x.to_be_bytes().as_ref().to_vec()))
            .collect(),
        user_point: registration.user_point.clone(),
        address_key: Bytes(address_key.to_vec()),
    })
}

// ---------------------------------------------------------------------------
// Auxiliary info
// ---------------------------------------------------------------------------

/// What a user's auxiliary-info run was for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuxBinding {
    scheme: SchemeId,
    network_key_id: KeyId,
    key_epoch: Epoch,
    root_id: RootId,
    /// The run's party order ([`UserKeyView::aux_parties`]).
    parties: Vec<ParticipantId>,
    attempt: u32,
}

impl AuxBinding {
    fn of(view: &UserKeyView, attempt: u32) -> Self {
        AuxBinding {
            scheme: view.scheme,
            network_key_id: view.network_key_id.clone(),
            key_epoch: view.key_epoch,
            root_id: view.root_id,
            parties: view.aux_parties(),
            attempt,
        }
    }

    /// Refuses (`ScopeMismatch`) a record of another user, key or party set.
    fn check(&self, view: &UserKeyView) -> OicResult<()> {
        let current = AuxBinding::of(view, self.attempt);
        if *self != current {
            return Err(OicError::scope(
                "the auxiliary record belongs to another user, key or party set",
            ));
        }
        Ok(())
    }
}

/// One party's auxiliary record from a user's run, with the binding that
/// composition checks.
pub(crate) struct UserAuxRecord {
    binding: AuxBinding,
    aux: AuxInfo<Level>,
}

struct AuxRun {
    binding: AuxBinding,
    worker: Worker<AuxMsg, AuxInfo<Level>>,
    next_incoming_id: u64,
}

/// One party's auxiliary-info runs for one user.
#[derive(Default)]
pub(crate) struct AuxState {
    /// Highest attempt this party started; a new run needs a higher one.
    last_attempt: Option<u32>,
    running: Option<AuxRun>,
    done: Option<Arc<UserAuxRecord>>,
}

impl AuxState {
    fn start(
        &mut self,
        me: &ParticipantId,
        binding: AuxBinding,
        primes: Primes,
        mut rng: ChaCha20Rng,
    ) -> OicResult<Vec<UserAuxMessage>> {
        if let Some(last) = self.last_attempt.filter(|last| binding.attempt <= *last) {
            return Err(OicError::resource_conflict(format!(
                "auxiliary-info attempt {} is not above attempt {last}, already started here",
                binding.attempt
            )));
        }
        let i = binding
            .parties
            .iter()
            .position(|p| p == me)
            .ok_or_else(|| OicError::scope("this party is not in the auxiliary-info run"))?;
        let i = u16::try_from(i).map_err(|_| OicError::invalid_request("too many parties"))?;
        let n = u16::try_from(binding.parties.len())
            .map_err(|_| OicError::invalid_request("too many parties"))?;
        let eid = wire::user_aux_execution_id(
            binding.scheme,
            &binding.network_key_id,
            binding.key_epoch,
            &binding.root_id,
            &binding.parties,
            binding.attempt,
        )?;
        let mut worker = Worker::spawn("cggmp24-user-aux", move |driver| {
            let eid = ExecutionId::new(&eid.0);
            driver.run(cggmp24::aux_info_gen(eid, i, n, primes).into_state_machine(&mut rng));
        })?;
        self.last_attempt = Some(binding.attempt);
        self.running = None;
        let first = worker.start();
        let mut run = AuxRun {
            binding,
            worker,
            next_incoming_id: 0,
        };
        let step = self.absorb(me, &mut run, first)?;
        if !step.finished {
            self.running = Some(run);
        }
        Ok(step.outgoing)
    }

    fn receive(&mut self, me: &ParticipantId, message: &UserAuxMessage) -> OicResult<UserAuxStep> {
        let Some(mut run) = self.running.take() else {
            return Err(not_found(format!(
                "no auxiliary-info run for {} is running here",
                message.root_id
            )));
        };
        let checked = (|| {
            if run.binding.attempt != message.attempt {
                return Err(not_found(format!(
                    "auxiliary-info attempt {} is not running here",
                    message.attempt
                )));
            }
            if message.network_key_id != run.binding.network_key_id
                || message.key_epoch != run.binding.key_epoch
                || message.root_id != run.binding.root_id
            {
                return Err(OicError::scope(
                    "auxiliary-info message is for another user, key or key epoch",
                ));
            }
            if message.to.as_ref().is_some_and(|to| to != me) {
                return Err(OicError::scope(
                    "auxiliary-info message is addressed to another party",
                ));
            }
            let sender = run
                .binding
                .parties
                .iter()
                .position(|p| *p == message.from && p != me)
                .ok_or_else(|| {
                    OicError::scope(format!(
                        "{} is not a peer in this auxiliary-info run",
                        message.from
                    ))
                })?;
            let msg: AuxMsg = wire::decode(message.payload.as_slice())?;
            Ok((sender, msg))
        })();
        let (sender, msg) = match checked {
            Ok(v) => v,
            Err(e) => {
                self.running = Some(run);
                return Err(e);
            }
        };
        let id = run.next_incoming_id;
        run.next_incoming_id += 1;
        let msg_type = if message.to.is_some() {
            MessageType::P2P
        } else {
            MessageType::Broadcast
        };
        let progress = run.worker.feed(Incoming {
            id,
            sender: sender as u16,
            msg_type,
            msg,
        });
        let step = self.absorb(me, &mut run, progress)?;
        if !step.finished {
            self.running = Some(run);
        }
        Ok(step)
    }

    /// Turn protocol progress into messages; store the record when the run
    /// finishes. A failed run is dropped and reported as `InvalidRequest`.
    fn absorb(
        &mut self,
        me: &ParticipantId,
        run: &mut AuxRun,
        p: Progress<AuxMsg, AuxInfo<Level>>,
    ) -> OicResult<UserAuxStep> {
        let outgoing = aux_messages(me, &run.binding, p.outgoing)?;
        match p.output {
            None => Ok(UserAuxStep {
                outgoing,
                finished: false,
            }),
            Some(Ok(aux)) => {
                self.done = Some(Arc::new(UserAuxRecord {
                    binding: run.binding.clone(),
                    aux,
                }));
                Ok(UserAuxStep {
                    outgoing,
                    finished: true,
                })
            }
            Some(Err(e)) => Err(OicError::invalid_request(format!(
                "cggmp24 user auxiliary info generation failed: {e}"
            ))),
        }
    }

    fn record(&self) -> OicResult<Arc<UserAuxRecord>> {
        self.done
            .clone()
            .ok_or_else(|| not_found("the user's auxiliary-info run has not finished here"))
    }
}

fn aux_messages(
    me: &ParticipantId,
    binding: &AuxBinding,
    outgoing: Vec<Outgoing<AuxMsg>>,
) -> OicResult<Vec<UserAuxMessage>> {
    outgoing
        .into_iter()
        .map(|m| {
            let to = match m.recipient {
                MessageDestination::AllParties => None,
                MessageDestination::OneParty(j) => Some(
                    binding
                        .parties
                        .get(usize::from(j))
                        .cloned()
                        .ok_or_else(|| OicError::internal("cggmp24 addressed an unknown party"))?,
                ),
            };
            Ok(UserAuxMessage {
                network_key_id: binding.network_key_id.clone(),
                key_epoch: binding.key_epoch,
                root_id: binding.root_id,
                attempt: binding.attempt,
                from: me.clone(),
                to,
                payload: wire::encode(&m.msg)?,
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Composition of one session's key share
// ---------------------------------------------------------------------------

/// A user session's signing set: the user's position and each validator's
/// position with its committee index, in session order.
struct SigningSet {
    user_at: usize,
    validators: Vec<(usize, usize)>,
}

impl SigningSet {
    /// Refuses (`InvalidRequest`) duplicates and fewer than `t` validators;
    /// (`ScopeMismatch`) another user's party, a validator outside the
    /// committee, and a set without the user party.
    fn new(view: &UserKeyView, participants: &[ParticipantId]) -> OicResult<SigningSet> {
        if participants.iter().collect::<BTreeSet<_>>().len() != participants.len() {
            return Err(OicError::invalid_request("signing set contains duplicates"));
        }
        let user = view.user_participant();
        let mut user_at = None;
        let mut validators = Vec::new();
        for (pos, p) in participants.iter().enumerate() {
            if *p == user {
                user_at = Some(pos);
            } else if is_user_participant(p) {
                return Err(OicError::scope(format!("{p} is another user's party")));
            } else {
                let k = view.committee.iter().position(|q| q == p).ok_or_else(|| {
                    OicError::scope(format!("{p} is not in the network committee"))
                })?;
                validators.push((pos, k));
            }
        }
        let user_at = user_at.ok_or_else(|| {
            OicError::scope("validators cannot sign for a user key without the user party; this backend has no network delegation")
        })?;
        if validators.len() < usize::from(view.threshold) {
            return Err(OicError::invalid_request(format!(
                "{} validators is below the network threshold {}",
                validators.len(),
                view.threshold
            )));
        }
        Ok(SigningSet {
            user_at,
            validators,
        })
    }
}

/// The secret weight of the party composing a session's key share.
enum Own<'a> {
    /// `a_u + tau_u`.
    User(&'a UserShareKey),
    /// `lambda_k * x_k` of the validator at this session position.
    Validator {
        at: usize,
        x: &'a NonZero<SecretScalar<Curve>>,
    },
}

/// The n-of-n key share of one user session for the party at position
/// `me`: public shares in session order adding up to `X_u`, this party's
/// weight, and each signer's auxiliary entries from the user's run.
fn compose(
    view: &UserKeyView,
    state: &PublicState,
    set: &SigningSet,
    participants: &[ParticipantId],
    record: &UserAuxRecord,
    me: usize,
    own: Own<'_>,
) -> OicResult<KeyShare<Suite>> {
    record.binding.check(view)?;
    let eval: Vec<NonZero<Scalar<Curve>>> = set
        .validators
        .iter()
        .map(|(_, k)| state.eval_points[*k])
        .collect();
    let mut shares: Vec<Option<NonZero<Point<Curve>>>> = vec![None; participants.len()];
    shares[set.user_at] = Some(state.user_share);
    let mut own_lambda = None;
    for (j, (pos, k)) in set.validators.iter().enumerate() {
        let lambda = lagrange_coefficient_at_zero(j, &eval)
            .ok_or_else(|| OicError::internal("Lagrange coefficient undefined"))?;
        shares[*pos] = Some(lambda * state.public_shares[*k]);
        if *pos == me {
            own_lambda = Some(lambda);
        }
    }
    let public_shares: Vec<NonZero<Point<Curve>>> = shares
        .into_iter()
        .collect::<Option<_>>()
        .ok_or_else(|| OicError::internal("a signer has no public share"))?;
    if state.address_key != public_shares.iter().sum::<Point<Curve>>() {
        return Err(OicError::scope(
            "the session's public shares do not add up to the address key",
        ));
    }
    let x = match own {
        Own::User(key) if me == set.user_at => {
            let a = SecretScalar::<Curve>::from_be_bytes(key.expose_secret().as_slice())
                .map_err(|_| OicError::internal("user share is not a scalar"))?;
            NonZero::from_scalar(a + state.tweak)
                .ok_or_else(|| OicError::invalid_request("a_u + tau_u is zero"))?
                .into_secret()
        }
        Own::Validator { at, x } if at == me => {
            let lambda = own_lambda
                .ok_or_else(|| OicError::scope("this participant is not in the signing set"))?;
            (lambda * x).into_secret()
        }
        _ => {
            return Err(OicError::internal(
                "composing party is not at its session position",
            ))
        }
    };
    let i = u16::try_from(me).map_err(|_| OicError::invalid_request("too many signers"))?;
    let core = DirtyIncompleteKeyShare::<Curve> {
        i,
        key_info: DirtyKeyInfo {
            curve: CurveName::new(),
            shared_public_key: state.address_key,
            public_shares,
            vss_setup: None,
        },
        x,
    }
    .validate()
    .map_err(|e| {
        OicError::scope(format!(
            "the composed user key share does not validate: {e}"
        ))
    })?;
    let mut positions = Vec::with_capacity(participants.len());
    for p in participants {
        positions.push(
            record
                .binding
                .parties
                .iter()
                .position(|q| q == p)
                .ok_or_else(|| {
                    OicError::scope(format!("{p} was not in the user's auxiliary-info run"))
                })?,
        );
    }
    let a = &record.aux;
    let aux = DirtyAuxInfo::<Level> {
        p: a.p.clone(),
        q: a.q.clone(),
        N: positions.iter().map(|k| a.N[*k].clone()).collect(),
        pedersen_params: positions
            .iter()
            .map(|k| a.pedersen_params[*k].clone())
            .collect(),
        security_level: std::marker::PhantomData,
    }
    .validate()
    .map_err(|e| {
        OicError::scope(format!(
            "the session's auxiliary info does not validate: {e}"
        ))
    })?;
    KeyShare::<Suite>::from_parts((core, aux)).map_err(|e| {
        OicError::scope(format!(
            "composed user key share and auxiliary info disagree: {e}"
        ))
    })
}

fn digest_of(payload: &NativeSigningPayload) -> OicResult<[u8; 32]> {
    payload
        .message_or_digest
        .as_slice()
        .try_into()
        .map_err(|_| {
            OicError::invalid_request(
                "prehashed secp256k1 payload must be exactly a 32-byte digest",
            )
        })
}

fn position(participants: &[ParticipantId], p: &ParticipantId) -> OicResult<usize> {
    participants
        .iter()
        .position(|q| q == p)
        .ok_or_else(|| OicError::scope("this participant is not in the signing set"))
}

fn signer_indexes(participants: &[ParticipantId]) -> OicResult<Vec<u16>> {
    (0..participants.len())
        .map(|j| u16::try_from(j).map_err(|_| OicError::invalid_request("too many signers")))
        .collect()
}

// ---------------------------------------------------------------------------
// The user's side
// ---------------------------------------------------------------------------

/// The user's side of super wallet signing on cggmp24: holds `a_u` and
/// co-signs with any `t` or more validators.
///
/// Use: [`Cggmp24UserSigner::new`] from the derived [`UserShareKey`] and
/// the [`UserKeyView`] the validators returned; run the auxiliary-info
/// ceremony once ([`Cggmp24UserSigner::aux_start`] and
/// [`Cggmp24UserSigner::aux_receive`]); then per payload
/// [`Cggmp24UserSigner::start_session`], [`Cggmp24UserSigner::advance`]
/// with every message addressed to the user, and
/// [`Cggmp24UserSigner::aggregate`] if the user aggregates. Before its
/// partial signature leaves, it claims the session's [`NativeNonceSlot`]
/// and operation in its own ledger, so it never co-signs a second operation
/// at one `(chain, account, nonce)`, nor one operation at two nonces.
pub struct Cggmp24UserSigner {
    participant: ParticipantId,
    view: UserKeyView,
    state: PublicState,
    key: UserShareKey,
    rng: Mutex<Box<dyn CryptoRngCore + Send>>,
    aux: Mutex<AuxState>,
    table: SessionTable,
}

impl Cggmp24UserSigner {
    /// Refuses what [`UserKeyView`] checks refuse (see the module docs):
    /// (`UnsupportedCapability`) another scheme; (`InvalidRequest`) a
    /// malformed view; (`ScopeMismatch`) public shares that are not a
    /// sharing of `X_net`, an `address_key` that is not
    /// `A_u + X_net + tau_u*G`, and a key whose point is not
    /// `view.user_point`.
    pub fn new(
        key: UserShareKey,
        view: UserKeyView,
        rng: Box<dyn CryptoRngCore + Send>,
    ) -> OicResult<Cggmp24UserSigner> {
        let state = PublicState::parse(&view)?;
        if key.user_point().as_slice() != view.user_point.as_slice() {
            return Err(OicError::scope(
                "the user share's point is not the view's user point",
            ));
        }
        Ok(Cggmp24UserSigner {
            participant: view.user_participant(),
            view,
            state,
            key,
            rng: Mutex::new(rng),
            aux: Mutex::new(AuxState::default()),
            table: SessionTable::new(),
        })
    }

    /// `sw-user:<root hex>`.
    pub fn participant(&self) -> &ParticipantId {
        &self.participant
    }

    /// The public view this signer was built from.
    pub fn view(&self) -> &UserKeyView {
        &self.view
    }

    /// Start the user's part of its auxiliary-info run with its own
    /// pregenerated primes. Every validator starts the same `attempt`.
    /// Refuses (`ResourceConflict`) an attempt that is not above the last
    /// one started here.
    pub fn aux_start(&self, attempt: u32, primes: Primes) -> OicResult<Vec<UserAuxMessage>> {
        let rng = fresh_rng(&self.rng);
        self.aux.lock().start(
            &self.participant,
            AuxBinding::of(&self.view, attempt),
            primes,
            rng,
        )
    }

    /// Feed one auxiliary-info message addressed to the user (or broadcast).
    /// Refuses (`NotFound`) a message for a run that is not running here,
    /// and (`ScopeMismatch`) one for another user, key or party.
    pub fn aux_receive(&self, message: &UserAuxMessage) -> OicResult<UserAuxStep> {
        self.aux.lock().receive(&self.participant, message)
    }

    /// Start the user side of a session. `participants` is the ordered
    /// signing set, the user included, exactly as the validators get it.
    ///
    /// Refuses, before the ledger sees anything: (`UnsupportedCapability`) a
    /// payload of another scheme; (`ScopeMismatch`) a payload for another
    /// key, a set without the user, another user's party or a validator
    /// outside the committee; (`InvalidRequest`) a digest that is not 32
    /// bytes, duplicates or fewer than `t` validators; (`NotFound`) an
    /// unfinished auxiliary-info run; (`ResourceConflict`) a reused session
    /// id.
    pub fn start_session(
        &self,
        session_id: &SigningSessionId,
        payload: &NativeSigningPayload,
        participants: &[ParticipantId],
        slot: &NativeNonceSlot,
        operation: &OperationFamilyId,
        ledger: &dyn OneTimeStateLedger,
    ) -> OicResult<ProtocolStep> {
        if payload.scheme_id != self.view.scheme {
            return Err(OicError::unsupported(format!(
                "this user signer signs only {:?} payloads",
                self.view.scheme
            )));
        }
        let party = UserParty::new(self.view.user_key_id(), slot.clone(), operation.clone());
        if payload.required_key_id != party.key.key_id() {
            return Err(OicError::scope(
                "payload required_key_id is not this user's key id",
            ));
        }
        let digest = digest_of(payload)?;
        let set = SigningSet::new(&self.view, participants)?;
        let record = self.aux.lock().record()?;
        let share = compose(
            &self.view,
            &self.state,
            &set,
            participants,
            &record,
            set.user_at,
            Own::User(&self.key),
        )?;
        let eid = wire::user_signing_execution_id(
            session_id,
            &self.view.network_key_id,
            self.view.key_epoch,
            &party,
            &self.view.address_key,
            participants,
            &payload.message_or_digest,
        )?;
        let plan = SessionPlan {
            key_id: self.view.network_key_id.clone(),
            key_epoch: self.view.key_epoch,
            generation: Epoch(0),
            payload: payload.clone(),
            digest,
            public_key: self.view.address_public_key(),
            participants: participants.to_vec(),
            roster: BTreeMap::new(),
            protocol_version: USER_PROTOCOL_VERSION,
            claim: Some((party.nonce_slot, party.operation)),
            share: Arc::new(share),
            i: u16::try_from(set.user_at)
                .map_err(|_| OicError::invalid_request("too many signers"))?,
            share_indexes: signer_indexes(participants)?,
            eid,
            record_key_id: self.view.network_key_id.clone(),
        };
        self.table.launch(
            &self.participant,
            session_id,
            plan,
            ledger,
            fresh_rng(&self.rng),
        )
    }

    /// Feed one peer message addressed to the user (or broadcast); the same
    /// checks as `CryptoProvider::advance_protocol`. Before the first
    /// round-3 message it claims the session's nonce slot and operation in
    /// `ledger`, then consumes its one-time record: a different operation at
    /// a claimed slot, or this operation at a second slot, returns
    /// `ResourceConflict` and aborts the session.
    pub fn advance(
        &self,
        session_id: &SigningSessionId,
        message: &PeerMessage,
        ledger: &dyn OneTimeStateLedger,
    ) -> OicResult<ProtocolStep> {
        self.table
            .advance(&self.participant, session_id, message, ledger)
    }

    /// Combine every party's partial signature into the 65-byte signature
    /// under `X_u` (low `s`, recovery id that recovers `X_u`), as
    /// `CryptoProvider::aggregate` does.
    pub fn aggregate(
        &self,
        session_id: &SigningSessionId,
        shares: &[(ParticipantId, Bytes)],
    ) -> OicResult<SignatureBytes> {
        self.table.aggregate(&self.participant, session_id, shares)
    }
}

// ---------------------------------------------------------------------------
// The validators' side
// ---------------------------------------------------------------------------

struct UserEntry {
    view: UserKeyView,
    state: PublicState,
    aux: Mutex<AuxState>,
}

/// One validator's registered users, per network key.
#[derive(Default)]
pub(crate) struct UserTable {
    users: Mutex<BTreeMap<(KeyId, RootId), Arc<UserEntry>>>,
}

impl UserTable {
    fn get(&self, key_id: &KeyId, root_id: &RootId) -> OicResult<Arc<UserEntry>> {
        self.users
            .lock()
            .get(&(key_id.clone(), *root_id))
            .cloned()
            .ok_or_else(|| not_found(format!("root {root_id} is not registered under {key_id}")))
    }
}

impl Cggmp24Secp256k1Provider {
    /// Register a user under the network key `key_id`: check the proof of
    /// knowledge of `a_u` and return the user's public [`UserKeyView`].
    ///
    /// Refuses (`NotFound`) an unloaded key; (`InvalidRequest`) a malformed
    /// point or `A_u + tau_u*G` equal to the identity; (`InvalidSignature`)
    /// a proof that does not verify; (`ResourceConflict`) another point for
    /// a root already registered under the key. The same registration again
    /// returns the same view.
    pub fn register_user(
        &self,
        key_id: &KeyId,
        registration: &UserRegistration,
    ) -> OicResult<UserKeyView> {
        let (descriptor, share) = {
            let keys = self.keys.lock();
            let k = keys
                .get(key_id)
                .ok_or_else(|| not_found(format!("no share loaded for key {key_id}")))?;
            (k.descriptor.clone(), k.share.clone())
        };
        registration.verify()?;
        let view = view_of(&descriptor, &share, registration)?;
        let state = PublicState::parse(&view)?;
        let mut users = self.users.users.lock();
        match users.get(&(key_id.clone(), registration.root_id)) {
            Some(e) if e.view.user_point == view.user_point => Ok(e.view.clone()),
            Some(_) => Err(OicError::resource_conflict(format!(
                "root {} is already registered under {key_id} with another user point",
                registration.root_id
            ))),
            None => {
                users.insert(
                    (key_id.clone(), registration.root_id),
                    Arc::new(UserEntry {
                        view: view.clone(),
                        state,
                        aux: Mutex::new(AuxState::default()),
                    }),
                );
                Ok(view)
            }
        }
    }

    /// The registered user's view; `NotFound` for an unknown key or user.
    pub fn user_view(&self, key_id: &KeyId, root_id: &RootId) -> OicResult<UserKeyView> {
        Ok(self.users.get(key_id, root_id)?.view.clone())
    }

    /// Start this validator's part of a registered user's auxiliary-info
    /// run, with primes it has not used in another run. Refuses (`NotFound`)
    /// an unregistered user and (`ResourceConflict`) an attempt that is not
    /// above the last one started here.
    pub fn user_aux_start(
        &self,
        key_id: &KeyId,
        root_id: &RootId,
        attempt: u32,
        primes: Primes,
    ) -> OicResult<Vec<UserAuxMessage>> {
        let entry = self.users.get(key_id, root_id)?;
        let rng = fresh_rng(&self.rng);
        let mut aux = entry.aux.lock();
        aux.start(
            &self.participant,
            AuxBinding::of(&entry.view, attempt),
            primes,
            rng,
        )
    }

    /// Feed one auxiliary-info message addressed to this validator (or
    /// broadcast). Refuses (`NotFound`) an unregistered user or a run that is
    /// not running here, (`ScopeMismatch`) a message from outside the run or
    /// addressed to another party, and (`InvalidRequest`) an undecodable
    /// payload or a run cggmp24 fails.
    pub fn user_aux_receive(&self, message: &UserAuxMessage) -> OicResult<UserAuxStep> {
        let entry = self.users.get(&message.network_key_id, &message.root_id)?;
        let mut aux = entry.aux.lock();
        aux.receive(&self.participant, message)
    }

    /// The validator side of `CryptoProvider::start_user_signing_session`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_user_session(
        &self,
        session_id: &SigningSessionId,
        key_id: &KeyId,
        payload: &NativeSigningPayload,
        participants: &[ParticipantId],
        user: &UserParty,
        ledger: &dyn OneTimeStateLedger,
        signer_generation: Epoch,
    ) -> OicResult<ProtocolStep> {
        if user.key.scheme != self.scheme || payload.scheme_id != self.scheme {
            return Err(OicError::unsupported(format!(
                "this {BACKEND_ID} instance signs only {:?} user keys",
                self.scheme
            )));
        }
        if payload.required_key_id != user.key.key_id() {
            return Err(OicError::scope(
                "payload required_key_id is not the user's key id",
            ));
        }
        if user.participant != user_participant_id(&user.key.root_id) {
            return Err(OicError::scope(
                "user participant does not belong to the user key",
            ));
        }
        let digest = digest_of(payload)?;
        let (key_epoch, share) = {
            let keys = self.keys.lock();
            let k = keys
                .get(key_id)
                .ok_or_else(|| not_found(format!("no share loaded for key {key_id}")))?;
            (k.descriptor.key_epoch, k.share.clone())
        };
        let entry = self.users.get(key_id, &user.key.root_id)?;
        let set = SigningSet::new(&entry.view, participants)?;
        let me = position(participants, &self.participant)?;
        let record = entry.aux.lock().record()?;
        let composed = compose(
            &entry.view,
            &entry.state,
            &set,
            participants,
            &record,
            me,
            Own::Validator {
                at: me,
                x: &share.core.x,
            },
        )?;
        let eid = wire::user_signing_execution_id(
            session_id,
            key_id,
            key_epoch,
            user,
            &entry.view.address_key,
            participants,
            &payload.message_or_digest,
        )?;
        let plan = SessionPlan {
            key_id: key_id.clone(),
            key_epoch,
            generation: signer_generation,
            payload: payload.clone(),
            digest,
            public_key: entry.view.address_public_key(),
            participants: participants.to_vec(),
            roster: self.roster.lock().clone(),
            protocol_version: USER_PROTOCOL_VERSION,
            claim: Some((user.nonce_slot.clone(), user.operation.clone())),
            share: Arc::new(composed),
            i: u16::try_from(me).map_err(|_| OicError::invalid_request("too many signers"))?,
            share_indexes: signer_indexes(participants)?,
            eid,
            record_key_id: key_id.clone(),
        };
        self.table.launch(
            &self.participant,
            session_id,
            plan,
            ledger,
            fresh_rng(&self.rng),
        )
    }
}

/// Development harness: run a user's auxiliary-info run between in-process
/// validators and the user signer. `validator_primes[k]` belongs to
/// `validators[k]`.
///
/// Messages move in waves; within a wave the parties work in parallel and
/// each gets its messages in order. In production the same `aux_start` and
/// `aux_receive` calls run over the authenticated, encrypted transport.
/// Refuses (`InvalidRequest`) unless `validators` is exactly the view's
/// committee with one set of primes each.
pub fn run_user_aux(
    validators: &[&Cggmp24Secp256k1Provider],
    user: &Cggmp24UserSigner,
    attempt: u32,
    validator_primes: Vec<Primes>,
    user_primes: Primes,
) -> OicResult<()> {
    let view = user.view();
    let mine: BTreeSet<&ParticipantId> = validators.iter().map(|v| v.participant()).collect();
    let wanted: BTreeSet<&ParticipantId> = view.committee.iter().collect();
    if mine != wanted
        || validators.len() != view.committee.len()
        || validator_primes.len() != validators.len()
    {
        return Err(OicError::invalid_request(
            "run_user_aux needs exactly the committee's validators and one set of primes each",
        ));
    }
    let mut queue = user.aux_start(attempt, user_primes)?;
    for (v, primes) in validators.iter().zip(validator_primes) {
        queue.extend(v.user_aux_start(&view.network_key_id, &view.root_id, attempt, primes)?);
    }
    let ids: Vec<&ParticipantId> = std::iter::once(user.participant())
        .chain(validators.iter().map(|v| v.participant()))
        .collect();
    let finished = Mutex::new(BTreeSet::new());
    while !queue.is_empty() {
        let wave = std::mem::take(&mut queue);
        let produced: Vec<OicResult<Vec<UserAuxMessage>>> = std::thread::scope(|scope| {
            let handles: Vec<_> =
                ids.iter()
                    .enumerate()
                    .map(|(k, id)| {
                        let (wave, finished) = (&wave, &finished);
                        scope.spawn(move || -> OicResult<Vec<UserAuxMessage>> {
                            let mut out = Vec::new();
                            for m in wave.iter().filter(|m| {
                                m.from != **id && m.to.as_ref().is_none_or(|to| to == *id)
                            }) {
                                let step = if k == 0 {
                                    user.aux_receive(m)?
                                } else {
                                    validators[k - 1].user_aux_receive(m)?
                                };
                                if step.finished {
                                    finished.lock().insert(k);
                                }
                                out.extend(step.outgoing);
                            }
                            Ok(out)
                        })
                    })
                    .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| {
                        Err(OicError::internal(
                            "an auxiliary-info party thread panicked",
                        ))
                    })
                })
                .collect()
        });
        for messages in produced {
            queue.extend(messages?);
        }
    }
    if finished.into_inner().len() != ids.len() {
        return Err(OicError::internal(
            "the user's auxiliary-info run ended before every party finished",
        ));
    }
    Ok(())
}
