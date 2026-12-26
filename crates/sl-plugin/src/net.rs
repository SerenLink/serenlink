//! The connection: TCP from the host, TLS 1.3 and WebSocket over it, as one state machine that
//! never waits. `step` does what can be done now and returns what happened.
use std::io::{self, Read, Write};
use std::sync::Arc;

use rustls::client::Resumption;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use sl_proto::frame::MAX_FRAME_BYTES;
use tungstenite::client::IntoClientRequest;
use tungstenite::handshake::MidHandshake;
use tungstenite::handshake::client::ClientHandshake;
use tungstenite::protocol::WebSocketConfig;
use tungstenite::{HandshakeError, Message, WebSocket};

use crate::host::{Connected, Host, Socket};
use crate::hybrid::X25519MLKEM768;

/// An `Envelope` with the largest `Frame`: the signed bytes, and room for the fields around them.
pub const MESSAGE_MAX: usize = MAX_FRAME_BYTES + 256;
/// The host cuts a chunk to the buffer it is given, so this is more than it ever has in one.
const CHUNK: usize = 256 * 1024;
/// Most bytes one `step` takes, so that a poll stays short.
const STEP_BYTES: usize = 1024 * 1024;
/// How long a connection is silent before it counts as dead. The server pings every 30 s.
const SILENT_MS: u64 = 90_000;
/// How long the way from the first try to an open session may take. A server that answers pings
/// but not the Hello would otherwise hold the device for good.
const OPEN_MS: u64 = 60_000;
/// How long a session lasts before the next wait is short again. A server that lets the device in
/// and then fails on what it is sent would otherwise be asked again every second.
const SETTLED_MS: u64 = 60_000;
/// Longest text that says why a connection ended. Part of it can be the other side's words, such
/// as the names in its certificate.
const WHY_CHARS: usize = 200;
/// RFC 9266: `tls-exporter`.
const BINDING_LABEL: &[u8] = b"EXPORTER-Channel-Binding";
const FIRST_RETRY_MS: u64 = 1_000;
const LAST_RETRY_MS: u64 = 300_000;

/// The web's roots, and `extra`, a certificate in DER, if there is one.
pub fn tls_config(extra: Option<&[u8]>) -> Result<Arc<ClientConfig>, rustls::Error> {
    let mut roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    if let Some(der) = extra {
        roots.add(CertificateDer::from(der.to_vec()))?;
    }
    // Deprecated because it has no post-quantum key exchange: the next lines give it one.
    #[allow(deprecated)]
    let ring = rustls::crypto::ring::default_provider();
    let provider = rustls::crypto::CryptoProvider {
        kx_groups: vec![&X25519MLKEM768, rustls::crypto::ring::kx_group::X25519],
        ..ring
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // A resumed session shows no certificate, so one that has expired since would pass.
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// The WebSocket is open. The value binds what the device signs to this connection.
    Opened([u8; 32]),
    Message(Vec<u8>),
    /// The connection is gone; the next attempt comes by itself. The text is short, on one line.
    Closed(String),
}

/// What WebSocket reads from and writes to: the plain side of TLS.
struct Plain(ClientConnection);

impl Read for Plain {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.reader().read(buf)
    }
}

impl Write for Plain {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.writer().write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum Stage {
    Tls(Box<Plain>),
    Upgrade(Box<MidHandshake<ClientHandshake<Plain>>>),
    Open(Box<WebSocket<Plain>>),
}

impl Stage {
    fn tls(&mut self) -> &mut ClientConnection {
        match self {
            Self::Tls(plain) => &mut plain.0,
            Self::Upgrade(mid) => &mut mid.get_mut().get_mut().0,
            Self::Open(ws) => &mut ws.get_mut().0,
        }
    }
}

enum State {
    Waiting {
        until_ms: u64,
    },
    /// The host gave no socket.
    Refused,
    Connecting {
        socket: Socket,
        since_ms: u64,
    },
    Up {
        socket: Socket,
        since_ms: u64,
        stage: Stage,
    },
}

pub struct Net {
    tls: Arc<ClientConfig>,
    /// Without the port.
    hostname: String,
    port: u16,
    name: ServerName<'static>,
    state: State,
    heard_ms: u64,
    /// When the server let the device in on this connection.
    let_in_ms: Option<u64>,
    retry_ms: u64,
    chunk: Vec<u8>,
}

impl Net {
    /// `None` if `hostname` is no name or address.
    pub fn new(tls: Arc<ClientConfig>, hostname: &str, port: u16) -> Option<Self> {
        Some(Self {
            tls,
            hostname: hostname.into(),
            port,
            name: ServerName::try_from(hostname.to_string()).ok()?,
            state: State::Waiting { until_ms: 0 },
            heard_ms: 0,
            let_in_ms: None,
            retry_ms: FIRST_RETRY_MS,
            chunk: vec![0; CHUNK],
        })
    }

    pub fn is_open(&self) -> bool {
        matches!(
            &self.state,
            State::Up {
                stage: Stage::Open(_),
                ..
            }
        )
    }

    /// On the way from nothing to an open WebSocket: more frequent steps make it shorter.
    pub fn is_opening(&self) -> bool {
        !matches!(self.state, State::Waiting { .. }) && !self.is_open()
    }

    /// The session on this connection is open. To be called again as long as it is: after
    /// `SETTLED_MS`, the next failure starts again with a short wait.
    pub fn let_in(&mut self, now_ms: u64) {
        let since_ms = *self.let_in_ms.get_or_insert(now_ms);
        if now_ms.saturating_sub(since_ms) >= SETTLED_MS {
            self.retry_ms = FIRST_RETRY_MS;
        }
    }

    /// The host's socket, if there is one.
    pub fn socket(&self) -> Option<Socket> {
        match &self.state {
            State::Waiting { .. } | State::Refused => None,
            State::Connecting { socket, .. } | State::Up { socket, .. } => Some(*socket),
        }
    }

    /// Do what can be done now. `random` is any number: the share of the wait that differs
    /// between devices is made from it.
    pub fn step(&mut self, host: &mut impl Host, now_ms: u64, random: u32) -> Vec<Event> {
        let mut events = Vec::new();
        if let Err(why) = self.advance(host, now_ms, &mut events) {
            self.close(host, now_ms, random);
            events.push(Event::Closed(clip(&why, WHY_CHARS)));
        }
        events
    }

    /// Send one message. On a connection that is not open, nothing happens.
    pub fn send(&mut self, host: &mut impl Host, message: Vec<u8>) {
        if let State::Up {
            socket,
            stage: Stage::Open(ws),
            ..
        } = &mut self.state
        {
            // A failure here shows again in the next `step`, which closes.
            let _ = ws.send(Message::binary(message));
            flush(&mut ws.get_mut().0, host, *socket);
        }
    }

    /// Let the connection go and wait before the next, half the wait of it at random.
    pub fn close(&mut self, host: &mut impl Host, now_ms: u64, random: u32) {
        if matches!(self.state, State::Waiting { .. }) {
            return;
        }
        if let Some(socket) = self.socket() {
            host.close(socket);
        }
        self.let_in_ms = None;
        let half = self.retry_ms / 2;
        let wait_ms = half + u64::from(random) * half / u64::from(u32::MAX);
        self.state = State::Waiting {
            until_ms: now_ms + wait_ms,
        };
        self.retry_ms = (self.retry_ms * 2).min(LAST_RETRY_MS);
    }

    fn advance(
        &mut self,
        host: &mut impl Host,
        now_ms: u64,
        events: &mut Vec<Event>,
    ) -> Result<(), String> {
        match &mut self.state {
            State::Waiting { until_ms } => {
                if now_ms >= *until_ms {
                    let Some(socket) = host.connect(&self.hostname, self.port) else {
                        // Not still waiting, so that `close` makes the wait grow.
                        self.state = State::Refused;
                        return Err("SignalK gives no socket".into());
                    };
                    self.state = State::Connecting {
                        socket,
                        since_ms: now_ms,
                    };
                }
                Ok(())
            }
            State::Connecting { socket, since_ms } => match host.connected(*socket) {
                Connected::Gone => Err("cannot connect".into()),
                Connected::NotYet if now_ms.saturating_sub(*since_ms) >= OPEN_MS => {
                    Err("cannot connect: no answer".into())
                }
                Connected::NotYet => Ok(()),
                Connected::Yes => {
                    let mut tls = ClientConnection::new(self.tls.clone(), self.name.clone())
                        .map_err(|e| format!("TLS: {e}"))?;
                    // The engine's credit limits what is on its way, and `flush` leaves nothing.
                    tls.set_buffer_limit(None);
                    let (socket, since_ms) = (*socket, *since_ms);
                    flush(&mut tls, host, socket);
                    self.heard_ms = now_ms;
                    let stage = Stage::Tls(Box::new(Plain(tls)));
                    self.state = State::Up {
                        socket,
                        since_ms,
                        stage,
                    };
                    Ok(())
                }
            },
            State::Refused => Ok(()),
            State::Up { .. } => self.up(host, now_ms, events),
        }
    }

    fn up(
        &mut self,
        host: &mut impl Host,
        now_ms: u64,
        events: &mut Vec<Event>,
    ) -> Result<(), String> {
        let State::Up {
            socket,
            since_ms,
            mut stage,
        } = std::mem::replace(&mut self.state, State::Waiting { until_ms: u64::MAX })
        else {
            return Ok(());
        };
        // `Net::close` must find the socket, whatever fails below.
        self.state = State::Connecting { socket, since_ms };
        // Asked before the last read: what is waiting in a socket that is now gone is lost, but
        // one that goes between the two calls has still been read.
        let connected = host.connected(socket);
        let mut taken = 0;
        let mut ended = false;
        while taken < STEP_BYTES {
            let n = host.receive(socket, &mut self.chunk);
            if n == 0 {
                break;
            }
            taken += n;
            self.heard_ms = now_ms;
            let mut rest = &self.chunk[..n];
            while !rest.is_empty() {
                let tls = stage.tls();
                // Takes nothing more once its buffer of plain bytes is full.
                let read = tls.read_tls(&mut rest).map_err(|e| format!("TLS: {e}"))?;
                let state = tls.process_new_packets().map_err(|e| {
                    // The other side is told why.
                    flush(tls, host, socket);
                    format!("TLS: {e}")
                })?;
                ended |= read == 0 || state.peer_has_closed();
                stage = read_plain(stage, self, events)?;
                if ended {
                    break;
                }
            }
        }
        stage = read_plain(stage, self, events)?;
        flush(stage.tls(), host, socket);
        self.state = State::Up {
            socket,
            since_ms,
            stage,
        };
        if ended || connected != Connected::Yes && taken == 0 {
            return Err("the server closed the connection".into());
        }
        if self.let_in_ms.is_none() && now_ms.saturating_sub(since_ms) >= OPEN_MS {
            return Err("the server does not answer".into());
        }
        if now_ms.saturating_sub(self.heard_ms) >= SILENT_MS {
            return Err("nothing heard for 90 s".into());
        }
        Ok(())
    }

    fn request(&self) -> Result<tungstenite::handshake::client::Request, String> {
        let authority = match self.port {
            443 => self.hostname.clone(),
            port => format!("{}:{port}", self.hostname),
        };
        format!("wss://{authority}/")
            .into_client_request()
            .map_err(|e| format!("the server's name: {e}"))
    }
}

/// The start of `text` on one line, for the status and the debug log.
pub fn clip(text: &str, chars: usize) -> String {
    let line = |c: char| if c.is_control() { ' ' } else { c };
    let mut clipped: String = text.chars().take(chars).map(line).collect();
    if text.chars().nth(chars).is_some() {
        clipped.push('…');
    }
    clipped
}

/// Take the decrypted bytes as far as they go.
fn read_plain(mut stage: Stage, net: &Net, events: &mut Vec<Event>) -> Result<Stage, String> {
    loop {
        stage = match stage {
            Stage::Tls(plain) if plain.0.is_handshaking() => return Ok(Stage::Tls(plain)),
            Stage::Tls(plain) => {
                let config = WebSocketConfig::default()
                    .read_buffer_size(16 * 1024)
                    .write_buffer_size(0)
                    .max_message_size(Some(MESSAGE_MAX))
                    .max_frame_size(Some(MESSAGE_MAX));
                let start = ClientHandshake::start(*plain, net.request()?, Some(config));
                match upgraded(start.map_err(|e| format!("WebSocket: {e}"))?.handshake())? {
                    Stage::Open(ws) => opened(ws, events)?,
                    waiting => return Ok(waiting),
                }
            }
            Stage::Upgrade(mid) => match upgraded(mid.handshake())? {
                Stage::Open(ws) => opened(ws, events)?,
                waiting => return Ok(waiting),
            },
            Stage::Open(mut ws) => match ws.read() {
                Ok(Message::Binary(bytes)) => {
                    events.push(Event::Message(bytes.to_vec()));
                    Stage::Open(ws)
                }
                // `read` has already answered a ping.
                Ok(Message::Ping(_) | Message::Pong(_)) => Stage::Open(ws),
                Ok(Message::Close(_)) => return Err("the server closed the connection".into()),
                Ok(Message::Text(_) | Message::Frame(_)) => {
                    return Err("the server sent text".into());
                }
                Err(tungstenite::Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => {
                    return Ok(Stage::Open(ws));
                }
                Err(e) => return Err(format!("WebSocket: {e}")),
            },
        };
    }
}

type Upgraded<T> = Result<T, HandshakeError<ClientHandshake<Plain>>>;

fn upgraded<R>(result: Upgraded<(WebSocket<Plain>, R)>) -> Result<Stage, String> {
    match result {
        Ok((ws, _)) => Ok(Stage::Open(Box::new(ws))),
        Err(HandshakeError::Interrupted(mid)) => Ok(Stage::Upgrade(Box::new(mid))),
        Err(HandshakeError::Failure(e)) => Err(format!("WebSocket: {e}")),
    }
}

fn opened(ws: Box<WebSocket<Plain>>, events: &mut Vec<Event>) -> Result<Stage, String> {
    let binding = ws
        .get_ref()
        .0
        .export_keying_material([0u8; 32], BINDING_LABEL, None)
        .map_err(|e| format!("TLS: no channel binding: {e}"))?;
    events.push(Event::Opened(binding));
    Ok(Stage::Open(ws))
}

/// Hand everything TLS wants to send to the host.
fn flush(tls: &mut ClientConnection, host: &mut impl Host, socket: Socket) {
    let mut out = Vec::new();
    while tls.wants_write() {
        if tls.write_tls(&mut out).is_err() {
            break;
        }
    }
    if !out.is_empty() {
        host.send(socket, &out);
    }
}
