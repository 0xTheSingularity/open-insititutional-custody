//! Bounded local IPC. The private DTOs cannot be reused as broadcast encoders.
//! The socket directory must be provisioned privately for the core/net pair;
//! neither participant nor chain private keys cross this interface.
//!
//! How to use it: in the core process, [`Server::bind`] a socket path inside
//! a private (mode 0700) directory and run [`Server::serve`] until a stop
//! flag is set; in the net process, build a [`Client`] on the same path.
//! Every failure (connect, timeout, oversize or malformed frame, unexpected
//! reply) is `AuthorityUnavailable` with no detail. Shown by
//! `tests/network.rs::frost_private_ipc_to_native_solana_with_reordered_rounds`.

use crate::{CeremonyStatus, CoreStatus, Outbound, SessionSummary, SignedHalt, SignerCore};
use oic_canonical_encoding::{canonical_bytes, from_canonical_bytes};
use oic_domain_types::*;
use oic_peer_wire::{CeremonyOpen, SessionControl, SessionReply, MAX_BODY_LEN};
use oic_signer::SigningMaterials;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    io::{Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

const TIMEOUT: Duration = Duration::from_secs(2);
// A directed MPC frame includes its fixed header; controls share the same cap.
const MAX_IPC: usize = MAX_BODY_LEN + 1024;

#[derive(Serialize, Deserialize)]
enum Request {
    Control { from: NodeId, body: Box<SessionControl>, materials: Option<Box<SigningMaterials>> },
    Deliver { from: NodeId, frame: Bytes },
    Outbound { offset: usize },
    Halt(SignedHalt),
    Status,
    Session(SigningSessionId),
    OpenCeremony(Box<CeremonyOpen>),
    DeliverCeremony { from: NodeId, frame: Bytes },
    CeremonyStatus { ceremony_id: SigningSessionId },
    AdvanceEnrollment(Box<MaterialEnrollment>),
    LoadedKey(KeyId),
    LoadedUserKeys(KeyId),
}

#[derive(Serialize, Deserialize)]
enum Reply {
    Control(Box<SessionReply>),
    Outbound(Option<(NodeId, u64, Bytes)>),
    Ceremony(CeremonyStatus),
    Done,
    Status(CoreStatus),
    Session(Option<SessionSummary>),
    Key(Option<Box<KeyDescriptor>>),
    Keys(Vec<KeyDescriptor>),
}

fn failure() -> OicError {
    OicError::new(ErrorCode::AuthorityUnavailable, "signer-core IPC unavailable or invalid")
}

fn read<T: DeserializeOwned>(stream: &mut UnixStream) -> OicResult<T> {
    let mut length = [0; 4];
    stream.read_exact(&mut length).map_err(|_| failure())?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_IPC {
        return Err(failure());
    }
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).map_err(|_| failure())?;
    from_canonical_bytes(&bytes).map_err(|_| failure())
}

fn write<T: Serialize>(stream: &mut UnixStream, value: &T) -> OicResult<()> {
    let bytes = canonical_bytes(value).map_err(|_| failure())?;
    if bytes.len() > MAX_IPC {
        return Err(failure());
    }
    stream.write_all(&(bytes.len() as u32).to_be_bytes()).and_then(|_| stream.write_all(&bytes)).map_err(|_| failure())
}

fn configure(stream: &UnixStream) -> OicResult<()> {
    stream.set_read_timeout(Some(TIMEOUT)).and_then(|_| stream.set_write_timeout(Some(TIMEOUT))).map_err(|_| failure())
}

/// macOS and the BSDs copy the listener's O_NONBLOCK flag to accepted sockets
/// (Linux does not). A non-blocking socket ignores the timeouts, so a client
/// slower than `accept` would fail with WouldBlock instead of being read.
fn accepted(stream: &UnixStream) -> OicResult<()> {
    stream.set_nonblocking(false).map_err(|_| failure())?;
    configure(stream)
}

/// Only a private, pre-existing directory is accepted. An existing socket is
/// never unlinked automatically: a second core must not steal its endpoint.
///
/// The socket file is created with mode 0600 and removed on drop.
pub struct Server {
    listener: UnixListener,
    path: PathBuf,
    core: Arc<SignerCore>,
}

impl Server {
    /// Bind `path` for `core`. Refuses when the parent is not a directory or
    /// is group/other accessible, or when `path` already exists.
    pub fn bind(path: impl AsRef<Path>, core: Arc<SignerCore>) -> OicResult<Self> {
        let path = path.as_ref();
        let parent = path.parent().ok_or_else(failure)?;
        let metadata = std::fs::symlink_metadata(parent).map_err(|_| failure())?;
        if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(failure());
        }
        let listener = UnixListener::bind(path).map_err(|_| failure())?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|_| failure())?;
        listener.set_nonblocking(true).map_err(|_| failure())?;
        Ok(Self { listener, path: path.to_owned(), core })
    }

    /// Answer one request per connection until `stop` is set. A malformed
    /// client loses only its connection; a listener failure ends the loop
    /// with an error.
    pub fn serve(&self, stop: &AtomicBool) -> OicResult<()> {
        while !stop.load(Ordering::Acquire) {
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    // A malformed client loses this connection, not the server.
                    let _ = self.connection(&mut stream);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(5)),
                Err(_) => return Err(failure()),
            }
        }
        Ok(())
    }

    fn connection(&self, stream: &mut UnixStream) -> OicResult<()> {
        accepted(stream)?;
        let response = match read::<Request>(stream)? {
            Request::Control { from, body, materials } => Ok(Reply::Control(Box::new(self.core.control(&from, &body, materials.as_deref())))),
            Request::Deliver { from, frame } => self.core.deliver(&from, frame.as_slice()).map(|_| Reply::Done),
            Request::Outbound { offset } => Ok(Reply::Outbound(self.core.outbound_at(offset).map(|m| (m.to, m.channel, Bytes(m.frame))))),
            Request::Halt(command) => self.core.halt(&command).map(|_| Reply::Done),
            Request::Status => Ok(Reply::Status(self.core.status())),
            Request::Session(id) => Ok(Reply::Session(self.core.session(&id))),
            Request::OpenCeremony(open) => self.core.open_ceremony(*open).map(|_| Reply::Done),
            Request::DeliverCeremony { from, frame } => self.core.deliver_ceremony(&from, frame.as_slice()).map(|_| Reply::Done),
            Request::CeremonyStatus { ceremony_id } => self.core.ceremony_status(&ceremony_id).map(Reply::Ceremony),
            Request::AdvanceEnrollment(enrollment) => self.core.advance_material_enrollment(*enrollment).map(|_| Reply::Done),
            Request::LoadedKey(key_id) => Ok(Reply::Key(self.core.loaded_key(&key_id).map(Box::new))),
            Request::LoadedUserKeys(key_id) => Ok(Reply::Keys(self.core.loaded_user_keys(&key_id))),
        };
        write(stream, &response)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The net process's handle to its core. Each call opens one connection,
/// sends one request and reads one reply.
#[derive(Clone)]
pub struct Client {
    path: PathBuf,
}

impl Client {
    /// A client for the socket at `path`; nothing connects until a call.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    fn call(&self, request: Request) -> OicResult<Reply> {
        let mut stream = UnixStream::connect(&self.path).map_err(|_| failure())?;
        configure(&stream)?;
        write(&mut stream, &request)?;
        read::<OicResult<Reply>>(&mut stream)?
    }

    /// Send one session control from gateway `from` to the core. `materials`
    /// are the objects an `Open`/`OpenFinalized` names by hash (the net
    /// process resolved them); pass `None` for every other control. See
    /// `SignerCore::control`.
    pub fn control(&self, from: &NodeId, body: SessionControl, materials: Option<SigningMaterials>) -> OicResult<SessionReply> {
        match self.call(Request::Control { from: from.clone(), body: Box::new(body), materials: materials.map(Box::new) })? {
            Reply::Control(reply) => Ok(*reply),
            _ => Err(failure()),
        }
    }

    /// Hand a peer MPC frame received from transport peer `from` to the
    /// core. See `SignerCore::deliver`.
    pub fn deliver(&self, from: &NodeId, frame: Vec<u8>) -> OicResult<()> {
        match self.call(Request::Deliver { from: from.clone(), frame: Bytes(frame) })? {
            Reply::Done => Ok(()),
            _ => Err(failure()),
        }
    }

    /// Poll from offset zero on every retransmission sweep. Each reply contains
    /// at most one directed frame, so session count never widens the IPC cap.
    pub fn outbound_at(&self, offset: usize) -> OicResult<Option<Outbound>> {
        match self.call(Request::Outbound { offset })? {
            Reply::Outbound(message) => Ok(message.map(|(to, channel, frame)| Outbound { to, channel, frame: frame.0 })),
            _ => Err(failure()),
        }
    }

    /// Apply a domain-operator-signed halt or unhalt; see `SignerCore::halt`
    /// for what it refuses (wrong node/epoch, non-next sequence, expired,
    /// bad signature). The node API's `POST /v1/node/halt` calls this.
    pub fn halt(&self, command: SignedHalt) -> OicResult<()> {
        match self.call(Request::Halt(command))? {
            Reply::Done => Ok(()),
            _ => Err(failure()),
        }
    }

    /// Read the core's [`CoreStatus`]. A signer's net process calls this
    /// before starting its transport, to advertise the core's measured
    /// generation and build in `Hello`.
    pub fn status(&self) -> OicResult<CoreStatus> {
        match self.call(Request::Status)? {
            Reply::Status(status) => Ok(status),
            _ => Err(failure()),
        }
    }

    /// [`SignerCore::open_ceremony`] over this socket: start a key-generation
    /// ceremony with this core as the opening participant.
    pub fn open_ceremony(&self, open: CeremonyOpen) -> OicResult<()> {
        match self.call(Request::OpenCeremony(Box::new(open)))? {
            Reply::Done => Ok(()),
            _ => Err(failure()),
        }
    }

    /// Read the public [`SessionSummary`] of one session, `None` if absent.
    pub fn session(&self, id: &SigningSessionId) -> OicResult<Option<SessionSummary>> {
        match self.call(Request::Session(id.clone()))? {
            Reply::Session(summary) => Ok(summary),
            _ => Err(failure()),
        }
    }

    /// [`SignerCore::deliver_ceremony`] over this socket: hand the core a
    /// frame the net process received on channel 21 from `from`.
    pub fn deliver_ceremony(&self, from: &NodeId, frame: Vec<u8>) -> OicResult<()> {
        match self.call(Request::DeliverCeremony { from: from.clone(), frame: Bytes(frame) })? {
            Reply::Done => Ok(()),
            _ => Err(failure()),
        }
    }

    /// [`SignerCore::ceremony_status`] over this socket.
    pub fn ceremony_status(&self, ceremony_id: &SigningSessionId) -> OicResult<CeremonyStatus> {
        match self.call(Request::CeremonyStatus { ceremony_id: ceremony_id.clone() })? {
            Reply::Ceremony(status) => Ok(status),
            _ => Err(failure()),
        }
    }

    /// The descriptor of `key_id` the core's signer has loaded, if any; see
    /// `SignerCore::loaded_key`.
    pub fn loaded_key(&self, key_id: &KeyId) -> OicResult<Option<KeyDescriptor>> {
        match self.call(Request::LoadedKey(key_id.clone()))? {
            Reply::Key(key) => Ok(key.map(|k| *k)),
            _ => Err(failure()),
        }
    }

    /// The super wallet user keys the core's signer has loaded on network
    /// key `key_id`; see `SignerCore::loaded_user_keys`.
    pub fn loaded_user_keys(&self, key_id: &KeyId) -> OicResult<Vec<KeyDescriptor>> {
        match self.call(Request::LoadedUserKeys(key_id.clone()))? {
            Reply::Keys(keys) => Ok(keys),
            _ => Err(failure()),
        }
    }

    /// Put a newer admin-signed material enrollment in force on the core's
    /// running signer; see `SignerCore::advance_material_enrollment`.
    pub fn advance_material_enrollment(&self, enrollment: MaterialEnrollment) -> OicResult<()> {
        match self.call(Request::AdvanceEnrollment(Box::new(enrollment)))? {
            Reply::Done => Ok(()),
            _ => Err(failure()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The server's listener is non-blocking. A client whose request arrives
    /// after `accept` must still be read within the connection timeout.
    #[test]
    fn accepted_connection_waits_for_a_slow_client() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("core.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = std::thread::spawn({
            let path = path.clone();
            move || {
                let mut stream = UnixStream::connect(&path).unwrap();
                std::thread::sleep(Duration::from_millis(200));
                stream.write_all(b"ping").unwrap();
            }
        });
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(5)),
                Err(e) => panic!("accept failed: {e}"),
            }
        };
        accepted(&stream).unwrap();
        let mut request = [0; 4];
        stream.read_exact(&mut request).expect("the accepted connection must wait for the client's bytes");
        assert_eq!(&request, b"ping");
        client.join().unwrap();
    }
}
