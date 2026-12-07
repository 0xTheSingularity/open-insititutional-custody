//! Runs one cggmp24 protocol instance on its own thread.
//!
//! cggmp24 protocols are `async` functions; their `round_based` sync
//! wrapper (`StateMachine`) shares state through an `Rc`, so it cannot move
//! between threads or sit inside a `Send + Sync` provider. A [`Worker`] owns
//! the state machine on a dedicated thread and talks to it over channels:
//!
//! 1. [`Worker::spawn`] starts the thread. Its body builds the state machine
//!    there (borrowing the thread's own RNG, key share, and execution id)
//!    and passes it to [`Driver::run`].
//! 2. [`Worker::start`] runs the protocol until it first needs a message and
//!    returns the messages it wants sent.
//! 3. [`Worker::feed`] hands it exactly one incoming message and runs it
//!    until it needs the next one or finishes.
//!
//! Dropping the `Worker` closes its inbox; a thread blocked waiting for a
//! message then exits and drops every secret it held.

use cggmp24::round_based::state_machine::{ProceedResult, StateMachine};
use cggmp24::round_based::{Incoming, Outgoing};
use oic_domain_types::*;
use std::sync::mpsc::{channel, Receiver, Sender};

enum Event<M, O> {
    Send(Outgoing<M>),
    NeedMessage,
    Done(Result<O, Failure>),
}

/// Why a protocol run failed, and whom cggmp24 itself blamed.
pub(crate) struct Failure {
    /// The error and its source chain, joined by `": "`.
    pub reason: String,
    /// Party indexes (positions in the run's party list) that cggmp24's
    /// own checks blamed; empty when it blamed nobody.
    pub blamed: Vec<u16>,
}

impl Failure {
    fn plain(reason: impl Into<String>) -> Self {
        Failure { reason: reason.into(), blamed: Vec::new() }
    }

    /// Read a cggmp24 error. cggmp24 0.7.0 records whom a failed proof
    /// check blames (`utils::AbortBlame { faulty_party, .. }`) only inside
    /// private error types, so the indexes are read from the error's
    /// `Debug` text. The pin `cggmp24 = "=0.7.0"` keeps that text fixed;
    /// the test `a_bad_round_message_is_attributed_to_its_signed_sender`
    /// fails if a new version changes it.
    fn from_error<E: std::error::Error>(e: &E) -> Self {
        let mut reason = e.to_string();
        let mut source = e.source();
        while let Some(s) = source {
            reason.push_str(": ");
            reason.push_str(&s.to_string());
            source = s.source();
        }
        Failure { reason, blamed: blamed_parties(&format!("{e:?}")) }
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

/// Every distinct `faulty_party: <index>` in a cggmp24 error's `Debug`
/// text, ascending.
fn blamed_parties(debug: &str) -> Vec<u16> {
    const KEY: &str = "faulty_party: ";
    let mut out: Vec<u16> = debug
        .match_indices(KEY)
        .filter_map(|(at, _)| {
            let rest = &debug[at + KEY.len()..];
            let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
            rest[..end].parse().ok()
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// What a protocol produced since the last call.
pub(crate) struct Progress<M, O> {
    /// Messages to send, in emission order.
    pub outgoing: Vec<Outgoing<M>>,
    /// `Some` once the protocol finished: its output, or why it failed.
    pub output: Option<Result<O, Failure>>,
}

/// The thread side of a [`Worker`]: drives one state machine to the end.
pub(crate) struct Driver<M, O> {
    events: Sender<Event<M, O>>,
    inbox: Receiver<Incoming<M>>,
}

impl<M, O> Driver<M, O> {
    /// Drive `sm` until it finishes, fails, or the worker is dropped.
    pub fn run<SM, E>(self, mut sm: SM)
    where
        SM: StateMachine<Output = Result<O, E>, Msg = M>,
        E: std::error::Error,
    {
        loop {
            let sent = match sm.proceed() {
                ProceedResult::SendMsg(m) => self.events.send(Event::Send(m)),
                ProceedResult::Yielded => Ok(()),
                ProceedResult::NeedsOneMoreMessage => {
                    if self.events.send(Event::NeedMessage).is_err() {
                        return;
                    }
                    let Ok(msg) = self.inbox.recv() else { return };
                    if sm.received_msg(msg).is_err() {
                        let _ = self.events.send(Event::Done(Err(Failure::plain("state machine refused a message it asked for"))));
                        return;
                    }
                    Ok(())
                }
                ProceedResult::Output(out) => {
                    let _ = self.events.send(Event::Done(out.map_err(|e| Failure::from_error(&e))));
                    return;
                }
                ProceedResult::Error(e) => {
                    let _ = self.events.send(Event::Done(Err(Failure::plain(format!("state machine: {e}")))));
                    return;
                }
            };
            if sent.is_err() {
                return;
            }
        }
    }
}

/// Handle to a protocol thread. See the module docs.
pub(crate) struct Worker<M, O> {
    inbox: Option<Sender<Incoming<M>>>,
    events: Receiver<Event<M, O>>,
    finished: bool,
}

impl<M: Send + 'static, O: Send + 'static> Worker<M, O> {
    /// Start a named thread running `body`, which must build its state
    /// machine and call [`Driver::run`]. Returns `Internal` if the OS cannot
    /// start a thread.
    pub fn spawn(name: &str, body: impl FnOnce(Driver<M, O>) + Send + 'static) -> OicResult<Self> {
        let (event_tx, event_rx) = channel();
        let (inbox_tx, inbox_rx) = channel();
        std::thread::Builder::new()
            .name(name.into())
            .spawn(move || body(Driver { events: event_tx, inbox: inbox_rx }))
            .map_err(|e| OicError::internal(format!("cannot start protocol thread: {e}")))?;
        Ok(Worker { inbox: Some(inbox_tx), events: event_rx, finished: false })
    }

    /// Run the protocol to its first message request.
    pub fn start(&mut self) -> Progress<M, O> {
        self.collect()
    }

    /// Deliver one incoming message and run to the next request or the end.
    /// A finished worker reports `Err` as its output.
    pub fn feed(&mut self, msg: Incoming<M>) -> Progress<M, O> {
        let delivered = !self.finished && self.inbox.as_ref().is_some_and(|tx| tx.send(msg).is_ok());
        if !delivered {
            self.finished = true;
            return Progress { outgoing: Vec::new(), output: Some(Err(Failure::plain("protocol already finished"))) };
        }
        self.collect()
    }

    fn collect(&mut self) -> Progress<M, O> {
        let mut outgoing = Vec::new();
        loop {
            match self.events.recv() {
                Ok(Event::Send(m)) => outgoing.push(m),
                Ok(Event::NeedMessage) => return Progress { outgoing, output: None },
                Ok(Event::Done(out)) => {
                    self.finished = true;
                    self.inbox = None;
                    return Progress { outgoing, output: Some(out) };
                }
                Err(_) => {
                    self.finished = true;
                    self.inbox = None;
                    return Progress { outgoing, output: Some(Err(Failure::plain("protocol thread stopped"))) };
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn blamed_parties_reads_every_abort_blame() {
        let debug = "SigningError(Aborted(InvalidPsi([(AbortBlame { faulty_party: 3, data_message: 7, proof_message: 7 }, (None,)), \
                     (AbortBlame { faulty_party: 1, data_message: 2, proof_message: 2 }, (None,)), (AbortBlame { faulty_party: 3, data_message: 9, proof_message: 9 }, (None,))])))";
        assert_eq!(super::blamed_parties(debug), vec![1, 3]);
        assert!(super::blamed_parties("SigningError(Aborted(MismatchedDelta))").is_empty());
    }
}
