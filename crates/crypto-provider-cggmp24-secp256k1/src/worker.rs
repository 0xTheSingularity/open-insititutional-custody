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
    Done(Result<O, String>),
}

/// What a protocol produced since the last call.
pub(crate) struct Progress<M, O> {
    /// Messages to send, in emission order.
    pub outgoing: Vec<Outgoing<M>>,
    /// `Some` once the protocol finished: its output, or why it failed.
    pub output: Option<Result<O, String>>,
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
        E: std::fmt::Display,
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
                        let _ = self.events.send(Event::Done(Err("state machine refused a message it asked for".into())));
                        return;
                    }
                    Ok(())
                }
                ProceedResult::Output(out) => {
                    let _ = self.events.send(Event::Done(out.map_err(|e| e.to_string())));
                    return;
                }
                ProceedResult::Error(e) => {
                    let _ = self.events.send(Event::Done(Err(format!("state machine: {e}"))));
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
            return Progress { outgoing: Vec::new(), output: Some(Err("protocol already finished".into())) };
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
                    return Progress { outgoing, output: Some(Err("protocol thread stopped".into())) };
                }
            }
        }
    }
}
