//! Witness traffic on channel 30 (RFC 0003 §6.2, §9): the D1 authority
//! publishes its signed checkpoints ([`publish_checkpoints`]) and a read-only
//! witness follows them ([`follow_witness`]). A witness never receives an MPC
//! or authority API.

use commonware_runtime::{BufferPooler, Metrics, Storage};
use oic_authorization_state::{Clock, SignedCheckpoint};
use oic_domain_types::*;
use oic_membership::{Role, SignedRoster, roster_hash};
use oic_node::{SendHandle, Transport};
use oic_peer_wire::{FrameKind, HEADER_LEN, MAX_BODY_LEN, PeerFrameV1};
use oic_service_witness::{JournalFloor, WITNESS_CHANNEL, Witness, WitnessMessage};
use std::{sync::Arc, time::Duration};
use tokio::sync::{oneshot, watch};

/// Synced progress only. The owner must retain the floor outside the witness's
/// rollback/failure domain; receiving this notification is not persistence.
///
/// `authority_checkpoint` is the newest D1 authority checkpoint this witness
/// has durably recorded. Retain it with the floor: it is what the authority
/// passes to `FileAuthorityStore::open_with_witness` when it reopens, so a
/// rolled-back authority snapshot is refused (RFC 0003 §6.2, §10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessProgress {
    /// The witness journal's durable floor; retain it outside the witness.
    pub floor: JournalFloor,
    /// The witness saw equivocating checkpoints and stopped accepting.
    pub quarantined: bool,
    /// Newest authority checkpoint durably recorded, if any.
    pub authority_checkpoint: Option<SignedCheckpoint>,
}

impl WitnessProgress {
    fn of<E: Storage + Metrics + BufferPooler>(witness: &Witness<E>) -> Self {
        Self { floor: witness.floor(), quarantined: witness.quarantined(), authority_checkpoint: witness.authority_checkpoint().cloned() }
    }
}

/// Publish the D1 authority's signed checkpoints to every roster witness
/// until `stop` fires (RFC 0003 §6.2, §9; channel 30).
///
/// Run it on the authority node beside its bridge. Every `every`, it calls
/// `checkpoint` (normally `|| authority.checkpoint()`) and sends the result
/// to each witness as an `Audit`-framed `WitnessMessage::AuthorityCheckpoint`,
/// one named recipient at a time. It resends the current checkpoint every
/// tick because channel mailboxes may drop frames (§4.2); a witness records
/// an unchanged checkpoint once and ignores the repeats. Recipients are the
/// roster nodes with the witness role that the channel-30 ACL lets this node
/// reach. Preconditions: `sender` belongs to a
/// transport running `roster`, and the ACL grants channel 30 from this
/// node's role to `Role::Witness`; otherwise it returns `InvalidRequest`
/// before sending anything. A refused send (`RosterMismatch` before the
/// connection converges, `Conflict` on a full queue) is retried on the next
/// tick; any other send error or a failing `checkpoint` call ends the task
/// with that error. The test
/// `authority_publishes_checkpoints_the_witness_retains_for_rollback_detection`
/// in `tests/witness.rs` shows it end to end.
pub async fn publish_checkpoints(
    sender: SendHandle,
    roster: SignedRoster,
    local: NodeId,
    checkpoint: impl Fn() -> OicResult<SignedCheckpoint> + Send,
    every: Duration,
    mut stop: oneshot::Receiver<()>,
) -> OicResult<()> {
    let epoch = roster.body.roster_epoch;
    let max_body_len = roster
        .body
        .channel_acl
        .iter()
        .find(|acl| acl.channel == WITNESS_CHANNEL)
        .map(|acl| (acl.max_message_size as usize).saturating_sub(HEADER_LEN).min(MAX_BODY_LEN))
        .filter(|limit| *limit > 0)
        .ok_or_else(|| OicError::invalid_request("witness channel frame limit is absent or too small"))?;
    let witnesses: Vec<NodeId> = roster
        .body
        .nodes
        .iter()
        .filter(|node| node.roles.contains(&Role::Witness) && roster.allows(WITNESS_CHANNEL, &local, &node.node_id))
        .map(|node| node.node_id.clone())
        .collect();
    if witnesses.is_empty() {
        return Err(OicError::invalid_request("the roster names no witness this node may publish to"));
    }
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = &mut stop => return Ok(()),
            _ = tick.tick() => {}
        }
        let current = checkpoint()?;
        let frame = PeerFrameV1::encode_public(&WitnessMessage::AuthorityCheckpoint(current), epoch, FrameKind::Audit, max_body_len)
            .map_err(|_| OicError::invalid_request("checkpoint exceeds the witness channel limit"))?;
        for witness in &witnesses {
            match sender.send(witness, WITNESS_CHANNEL, frame.clone()).await {
                Ok(()) => {}
                Err(error) if matches!(error.code, ErrorCode::RosterMismatch | ErrorCode::Conflict) => {}
                Err(error) => return Err(error),
            }
        }
    }
}

/// Follow authenticated Audit frames until stopped, then return the witness for
/// offline export/inspection. The watch channel carries the newest synced floor
/// and sticky quarantine, not confidential records. Malformed peer data is
/// discarded. Storage failure or a changed active roster stops the follower;
/// neither is retried against an ambiguously persisted journal.
///
/// `transport` must run on the production Commonware Tokio runtime. The witness
/// journal may use that same context or another supervised storage context.
pub async fn follow_witness<E: Storage + Metrics + BufferPooler>(
    mut transport: Transport,
    mut witness: Witness<E>,
    clock: Arc<dyn Clock>,
    mut stop: oneshot::Receiver<()>,
    progress: watch::Sender<WitnessProgress>,
) -> OicResult<Witness<E>> {
    let result = async {
        let epoch = transport.roster().body.roster_epoch;
        let transport_hash = roster_hash(&transport.roster().body)?;
        if transport.node_id() != witness.node_id() {
            return Err(OicError::scope("witness and transport identities differ"));
        }
        let max_body_len = transport
            .roster()
            .body
            .channel_acl
            .iter()
            .find(|acl| acl.channel == WITNESS_CHANNEL)
            .map(|acl| (acl.max_message_size as usize).saturating_sub(HEADER_LEN).min(MAX_BODY_LEN))
            .filter(|limit| *limit > 0)
            .ok_or_else(|| OicError::invalid_request("witness channel frame limit is absent or too small"))?;
        let active = witness.active_roster(clock.now())?;
        if roster_hash(&active.body)? != transport_hash {
            return Err(OicError::new(ErrorCode::RosterMismatch, "witness and transport roster views differ"));
        }
        progress.send_replace(WitnessProgress::of(&witness));
        loop {
            let event = tokio::select! {
                _ = &mut stop => break Ok(()),
                event = transport.recv() => event.ok_or_else(|| OicError::new(ErrorCode::AuthorityUnavailable, "witness transport stopped"))?,
            };
            let now = clock.now();
            if roster_hash(&witness.active_roster(now)?.body)? != transport_hash {
                return Err(OicError::new(ErrorCode::RosterMismatch, "witness roster changed; restart transport"));
            }
            if event.channel != WITNESS_CHANNEL {
                continue;
            }
            let Ok(frame) = PeerFrameV1::decode(&event.bytes, epoch, FrameKind::Audit, max_body_len) else {
                continue;
            };
            match witness.handle_authenticated(&event.from, event.channel, frame.body(), now).await {
                Ok(_) => {
                    progress.send_replace(WitnessProgress::of(&witness));
                }
                Err(error) if error.code == ErrorCode::AuthorityUnavailable => break Err(error),
                Err(_) => {}
            }
        }
    }
    .await;
    let shutdown = transport.shutdown().await;
    result?;
    shutdown?;
    Ok(witness)
}
