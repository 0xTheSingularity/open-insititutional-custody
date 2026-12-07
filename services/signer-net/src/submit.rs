//! D2 command submission from a gateway that is not a replica (RFC 0003 §5
//! steps 3-5, §13.2, §15.5): a [`ProposalClient`] on the gateway sends
//! `oic_peer_wire::ProposalRequest`s over channel 12 to one D2 replica, whose
//! [`ProposalServer`] checks admission, preflights the batch against its
//! finalized state, and queues it on the replica's own `Proposer`.
//!
//! How to use it:
//! 1. On a replica, build [`ProposalServer::new`] from its running
//!    `ConsensusHost` runtime and the same pinned `Executor`, and pass every
//!    channel-12 event from `ConsensusHost::recv` to [`ProposalServer::answer`].
//! 2. On the gateway (a node with the `Gateway` role, which may also be a
//!    keyless follower), build [`ProposalClient::new`] with its transport
//!    sender, pass every channel-12 event it receives to
//!    [`ProposalClient::deliver`], wrap it in [`Submitter::Gateway`], and call
//!    [`Submitter::submit_until`] with the gateway's finalized `progress` and
//!    a predicate that recognizes the batch's effect.
//!
//! Delivery is not reliable on its own and is not meant to be: a request or
//! reply can be dropped by a full custody queue, a full replica proposal
//! queue refuses with `AuthorityUnavailable`, and a queued batch is lost when
//! the view it was proposed in is nullified. `submit_until` therefore treats
//! a queued reply as a hint only and resubmits with backoff until the effect
//! is in finalized state. That is safe because every batch the custody
//! lifecycle submits (bootstrap, approvals, `Reserve`, `Release`,
//! `RecordSignature`) is refused by the transition function once applied:
//! a duplicate copy is refused by the replica's preflight, or at worst costs
//! one nullified view, and never applies twice. Every replica re-executes the
//! batch, so admission here never lets a gateway order what the transition
//! function refuses. `tests/finalized.rs::
//! gateway_drives_the_d2_lifecycle_through_replica_submission` runs both ends
//! over real TCP with no settling delay.

use oic_authorization_state::Clock;
use oic_domain_types::*;
use oic_membership::{CommitteeKind, Role, SignedRoster};
use oic_node::{Event, SendHandle};
use oic_peer_wire::{HEADER_LEN, MAX_BODY_LEN, ProposalQueued, ProposalReply, ProposalRequest};
use oic_replicated_authority::{
    Command, Executor, Proposer, ReplicatedState,
    runtime::{FinalizedSnapshot, Running},
};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{oneshot, watch},
    time::Instant,
};

const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
/// First wait for finality after a submission; it doubles up to
/// [`RESUBMIT_MAX`] so a slow but live committee sees few duplicates.
const RESUBMIT_FIRST: Duration = Duration::from_secs(2);
const RESUBMIT_MAX: Duration = Duration::from_secs(10);
static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

fn denied() -> OicError {
    OicError::new(ErrorCode::PeerNotAdmitted, "D2 proposal peer or channel not admitted")
}

fn replica(roster: &SignedRoster, node: &NodeId) -> bool {
    roster.node(node).is_some_and(|n| n.roles.contains(&Role::Authority))
        && roster.body.committees.iter().any(|c| matches!(c.kind, CommitteeKind::AuthorityD2 { .. }) && c.members.contains(node))
}

fn admitted(roster: &SignedRoster, gateway: &NodeId, replica_id: &NodeId) -> bool {
    roster.node(gateway).is_some_and(|n| n.roles.contains(&Role::Gateway))
        && replica(roster, replica_id)
        && roster.allows(12, gateway, replica_id)
        && roster.allows(12, replica_id, gateway)
}

fn body_limit(roster: &SignedRoster) -> OicResult<usize> {
    let acl = roster.body.channel_acl.iter().find(|acl| acl.channel == 12).ok_or_else(denied)?;
    Ok((acl.max_message_size as usize).saturating_sub(HEADER_LEN).min(MAX_BODY_LEN))
}

/// A replica's channel-12 endpoint for gateway command batches.
///
/// It answers a `ProposalRequest` from an admitted gateway by re-executing
/// the batch against its latest finalized state at its own clock (so a batch
/// that cannot apply never costs a consensus view) and then queueing it on
/// its `Proposer`. Refusals are encoded in the `ProposalReply` with a stable
/// code and no detail: `RecoveryRequired` before the first finalized block,
/// the transition's own code for a batch that does not apply, `InvalidRequest`
/// for a batch outside the block limits, and `AuthorityUnavailable` when the
/// proposal queue is full, so a gateway backs off and resubmits instead of
/// losing the batch silently. `Ok` is only "queued": see
/// [`Submitter::submit_until`] for how the gateway learns the outcome.
pub struct ProposalServer {
    node_id: NodeId,
    roster: SignedRoster,
    proposer: Proposer,
    executor: Executor,
    progress: watch::Receiver<FinalizedSnapshot>,
    clock: Arc<dyn Clock>,
    max_body_len: usize,
}

impl ProposalServer {
    /// `running` must be this replica's runtime (followers have no proposer:
    /// `ScopeMismatch`), `executor` the same pinned executor, and `roster` the
    /// validated active roster in which `node_id` is a D2 replica
    /// (`PeerNotAdmitted` otherwise).
    pub fn new(running: &Running, executor: Executor, roster: SignedRoster, node_id: NodeId, clock: Arc<dyn Clock>) -> OicResult<Self> {
        if !replica(&roster, &node_id) {
            return Err(denied());
        }
        let proposer = running.proposer.clone().ok_or_else(|| OicError::scope("only a D2 replica can serve proposals"))?;
        let max_body_len = body_limit(&roster)?;
        Ok(Self { node_id, roster, proposer, executor, progress: running.progress.clone(), clock, max_body_len })
    }

    /// Answer one channel-12 frame from `authenticated_sender` with an encoded
    /// `ProposalReply`. A sender that is not an admitted gateway is
    /// `PeerNotAdmitted` and a malformed frame `InvalidRequest`; neither gets
    /// a reply. Blocks while it re-executes the batch.
    pub fn handle(&self, authenticated_sender: &NodeId, frame: &[u8]) -> OicResult<Vec<u8>> {
        if !admitted(&self.roster, authenticated_sender, &self.node_id) {
            return Err(denied());
        }
        let epoch = self.roster.body.roster_epoch;
        let ProposalRequest::Submit { request_id, commands } =
            ProposalRequest::decode(frame, epoch, self.max_body_len).map_err(|_| OicError::invalid_request("invalid proposal frame"))?;
        let result = self.queue(commands).map_err(|error| OicError::new(error.code, "proposal refused"));
        ProposalReply { request_id, result }.encode(epoch, self.max_body_len).map_err(|_| OicError::internal("proposal reply cannot be encoded"))
    }

    fn queue(&self, commands: Vec<Command>) -> OicResult<ProposalQueued> {
        let snapshot = self.progress.borrow().clone();
        if snapshot.floor.height == 0 {
            return Err(OicError::new(ErrorCode::RecoveryRequired, "no finalized state yet"));
        }
        self.executor.execute((*snapshot.state).clone(), &commands, self.clock.now())?;
        let count = u32::try_from(commands.len()).map_err(|_| OicError::invalid_request("proposal batch outside limits"))?;
        self.proposer.submit(commands)?;
        Ok(ProposalQueued { commands: count })
    }

    /// Serve one received event: a channel-12 frame is handled off the
    /// reactor and its reply sent back to the sender; anything else is
    /// ignored. Use it in the replica host's receive loop.
    pub async fn answer(self: &Arc<Self>, event: Event, sender: &SendHandle) {
        if event.channel != 12 {
            return;
        }
        let server = self.clone();
        let from = event.from.clone();
        if let Ok(Ok(reply)) = tokio::task::spawn_blocking(move || server.handle(&from, &event.bytes)).await {
            let _ = sender.send(&event.from, 12, reply).await;
        }
    }
}

/// A gateway's channel-12 client for one D2 replica.
///
/// Clone it freely; clones share the pending replies. The host must pass its
/// received channel-12 events to [`Self::deliver`], or every submission times
/// out.
#[derive(Clone)]
pub struct ProposalClient {
    sender: SendHandle,
    replica: NodeId,
    epoch: u64,
    max_body_len: usize,
    pending: Arc<Mutex<BTreeMap<u64, oneshot::Sender<Vec<u8>>>>>,
}

impl ProposalClient {
    /// `roster` must be the validated active roster of `sender`'s transport;
    /// `gateway` (this node) needs the `Gateway` role and `replica` must be a
    /// D2 replica it may reach on channel 12 (`PeerNotAdmitted` otherwise).
    pub fn new(sender: SendHandle, roster: &SignedRoster, gateway: &NodeId, replica: &NodeId) -> OicResult<Self> {
        if !admitted(roster, gateway, replica) {
            return Err(denied());
        }
        Ok(Self {
            sender,
            replica: replica.clone(),
            epoch: roster.body.roster_epoch,
            max_body_len: body_limit(roster)?,
            pending: Arc::new(Mutex::new(BTreeMap::new())),
        })
    }

    /// Send `commands` as one batch and wait for the replica's reply.
    ///
    /// `Ok` means queued for proposal, not ordered: wait for the effect in
    /// finalized state. A refusal carries the replica's code. A lost request
    /// or reply is `AuthorityUnavailable`; the batch may still be ordered, so
    /// read finalized state before submitting it again, as
    /// [`Submitter::submit_until`] does.
    pub async fn submit(&self, commands: Vec<Command>) -> OicResult<ProposalQueued> {
        let request_id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
        let lost = || OicError::new(ErrorCode::AuthorityUnavailable, "proposal outcome unknown; read finalized state before resubmitting");
        let frame = ProposalRequest::Submit { request_id, commands }
            .encode(self.epoch, self.max_body_len)
            .map_err(|_| OicError::invalid_request("proposal batch exceeds the channel frame limit"))?;
        let (reply, receive) = oneshot::channel();
        self.pending.lock().expect("pending proposals").insert(request_id, reply);
        let sent = self.sender.send(&self.replica, 12, frame).await;
        let bytes = match sent {
            Ok(()) => tokio::time::timeout(REPLY_TIMEOUT, receive).await.ok().and_then(Result::ok),
            Err(_) => None,
        };
        self.pending.lock().expect("pending proposals").remove(&request_id);
        let reply = ProposalReply::decode(&bytes.ok_or_else(lost)?, self.epoch, self.max_body_len).map_err(|_| lost())?;
        if reply.request_id != request_id {
            return Err(lost());
        }
        reply.result
    }

    /// Hand a received event to the waiting [`Self::submit`]. Returns whether
    /// the event was this replica's correlated proposal reply.
    pub fn deliver(&self, event: &Event) -> bool {
        if event.channel != 12 || event.from != self.replica {
            return false;
        }
        let Ok(reply) = ProposalReply::decode(&event.bytes, self.epoch, self.max_body_len) else { return false };
        match self.pending.lock().expect("pending proposals").remove(&reply.request_id) {
            Some(waiter) => waiter.send(event.bytes.clone()).is_ok(),
            None => false,
        }
    }
}

/// Where a D2 command batch goes: the local replica's queue, or a replica
/// reached over channel 12.
#[derive(Clone)]
pub enum Submitter {
    /// This node is a D2 replica: queue on its own proposer.
    Replica(Proposer),
    /// This node is a gateway: send to a replica over channel 12.
    Gateway(ProposalClient),
}

impl Submitter {
    /// Queue `commands` once; see [`ProposalClient::submit`] for what `Ok`
    /// means. Prefer [`Self::submit_until`], which also survives a lost
    /// request, a full queue and a nullified view.
    pub async fn submit(&self, commands: Vec<Command>) -> OicResult<()> {
        match self {
            Self::Replica(proposer) => proposer.submit(commands),
            Self::Gateway(client) => client.submit(commands).await.map(|_| ()),
        }
    }

    /// Submit `commands` until `done` holds on finalized state, then return
    /// `Ok`.
    ///
    /// `progress` must be this node's synced finalized view (a follower's or
    /// replica's `Running::progress`), and `done` must recognize the batch's
    /// effect, for example "the reservation exists". Use it only for batches
    /// the transition function refuses to apply twice, which covers every
    /// custody lifecycle command; see the module docs.
    ///
    /// Each round checks `done` first, submits, then waits for finality for a
    /// window that starts at 2 s and doubles to 10 s. Every failure is retried
    /// in the next round: a lost reply, a full replica queue
    /// (`AuthorityUnavailable`) and a replica without finalized state
    /// (`RecoveryRequired`), but also a refusal, because the replica preflights
    /// against its own finalized view, which can be behind this node's (a
    /// `Release` refused `NotFound` before the replica saw the reservation).
    /// When `deadline` passes first the result is the last refusal, or
    /// `OrderingUnavailable` if the last round was queued; a stopped finalized
    /// log is `AuthorityUnavailable`. Either way the batch may still be
    /// ordered later: check `done` again before deciding it was not.
    ///
    /// `tests/finalized.rs::gateway_drives_the_d2_lifecycle_through_replica_submission`
    /// submits the bootstrap this way from a keyless gateway.
    pub async fn submit_until(
        &self,
        commands: Vec<Command>,
        progress: &watch::Receiver<FinalizedSnapshot>,
        done: impl Fn(&ReplicatedState) -> bool,
        deadline: Duration,
    ) -> OicResult<()> {
        let end = Instant::now() + deadline;
        let mut window = RESUBMIT_FIRST;
        loop {
            if done(&progress.borrow().state) {
                return Ok(());
            }
            if Instant::now() >= end {
                return Err(OicError::new(ErrorCode::OrderingUnavailable, "submitted commands not finalized before the deadline"));
            }
            let refused = self.submit(commands.clone()).await.err();
            if finalized_within(progress, &done, window.min(end.saturating_duration_since(Instant::now()))).await? {
                return Ok(());
            }
            if let Some(error) = refused.filter(|_| Instant::now() >= end) {
                return Err(error);
            }
            window = (window * 2).min(RESUBMIT_MAX);
        }
    }
}

/// Whether `done` holds on finalized state within `window`.
async fn finalized_within(progress: &watch::Receiver<FinalizedSnapshot>, done: &impl Fn(&ReplicatedState) -> bool, window: Duration) -> OicResult<bool> {
    let mut progress = progress.clone();
    let wait = async {
        loop {
            if done(&progress.borrow_and_update().state) {
                return Ok(());
            }
            progress.changed().await.map_err(|_| OicError::new(ErrorCode::AuthorityUnavailable, "finalized log stopped"))?;
        }
    };
    match tokio::time::timeout(window, wait).await {
        Ok(result) => result.map(|()| true),
        Err(_) => Ok(false),
    }
}
