//! A SignalK and a server in memory: `World` is the plugin's `Host`, and its sockets lead over
//! TLS 1.3 and WebSocket to the reference server. Time moves only when a test moves it.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::sync::{Arc, OnceLock};

use prost::Message as _;
use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection};
use sl_hunt::oracle::Event;
use sl_plugin::host::{Connected, Host, Socket};
use sl_plugin::shell::{Build, HARDWARE_ID};
use sl_proto::auth::KeySigner;
use sl_proto::device_cert::DeviceCert;
use sl_proto::wire::{Body, DeviceState, Envelope};
use sl_server_core::store::Registration;
use sl_server_core::test_identity;
use sl_server_core::types::SessionId;
use sl_sim::refserver::RefServer;
use tungstenite::handshake::MidHandshake;
use tungstenite::handshake::server::{NoCallback, ServerHandshake};
use tungstenite::{HandshakeError, Message, WebSocket};

pub const HOSTNAME: &str = "ingest.example.com";
pub const DEVICE: [u8; 16] = [0xd1; 16];
/// The computer's clock when `now_ms` is 0.
pub const UTC_MS: u64 = 1_800_000_000_000;
/// How long the server waits for a session to open, as the gateway does.
const LOGIN_MS: u64 = 10_000;
/// Most bytes that Node reads from a socket at once.
const NODE_CHUNK: usize = 64 * 1024;
const GRANT: [u64; 3] = [4 << 20; 3];

/// Which certificate the server shows. All are signed by the development root.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Shown {
    Good,
    /// For many other names, all of them long.
    OtherNames,
    Expired,
    NotYetValid,
}

struct Certs {
    root: &'static [u8],
    server: Arc<ServerConfig>,
    /// The same without the hybrid key exchange.
    classic: Arc<ServerConfig>,
    other_names: Arc<ServerConfig>,
    expired: Arc<ServerConfig>,
    not_yet_valid: Arc<ServerConfig>,
}

fn certs() -> &'static Certs {
    static CERTS: OnceLock<Certs> = OnceLock::new();
    CERTS.get_or_init(|| {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut ca = CertificateParams::new(vec![]).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root = ca.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca, ca_key);
        let config = |provider: CryptoProvider, leaf: CertificateParams| {
            let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
            let leaf = leaf.signed_by(&key, &issuer).unwrap();
            let chain = vec![CertificateDer::from(leaf.der().to_vec())];
            let key = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
            let config = ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .unwrap();
            Arc::new(config)
        };
        let leaf = |names: Vec<String>, from: i32, to: i32| {
            let mut leaf = CertificateParams::new(names).unwrap();
            leaf.not_before = rcgen::date_time_ymd(from, 1, 1);
            leaf.not_after = rcgen::date_time_ymd(to, 1, 1);
            leaf
        };
        let good = || leaf(vec![HOSTNAME.into()], 2000, 4000);
        let others = (0..50).map(|i| format!("{}.{i}.example.com", "a".repeat(60)));
        let provider = rustls::crypto::aws_lc_rs::default_provider;
        let classic = CryptoProvider {
            kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
            ..provider()
        };
        Certs {
            root: Box::leak(root.der().to_vec().into_boxed_slice()),
            server: config(provider(), good()),
            classic: config(classic, good()),
            other_names: config(provider(), leaf(others.collect(), 2000, 4000)),
            expired: config(provider(), leaf(vec![HOSTNAME.into()], 2000, 2001)),
            not_yet_valid: config(provider(), leaf(vec![HOSTNAME.into()], 3999, 4000)),
        }
    })
}

/// A development build that trusts this world's servers.
pub fn build() -> Build {
    static STORE: OnceLock<Vec<u8>> = OnceLock::new();
    Build {
        trust_store: STORE.get_or_init(test_identity::trust_store),
        dev_root: certs().root,
    }
}

pub fn registration(public_key: [u8; 32]) -> Registration {
    let cert = DeviceCert {
        public_key,
        device_id: DEVICE,
        hardware_id: HARDWARE_ID.into(),
        serial: 1,
    };
    let issuer = KeySigner::from_seed(test_identity::IDENTITY_SEED);
    Registration {
        public_key,
        hardware_id: HARDWARE_ID.into(),
        certificate: cert.sign(&issuer).unwrap(),
        state: DeviceState::Active,
    }
}

struct Plain(ServerConnection);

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

#[allow(clippy::large_enum_variant, reason = "a handful, in a test")]
enum Stage {
    Tls(Plain),
    Upgrade(MidHandshake<ServerHandshake<Plain, NoCallback>>),
    Open(Box<WebSocket<Plain>>, SessionId),
    Closed,
}

impl Stage {
    fn tls(&mut self) -> Option<&mut ServerConnection> {
        match self {
            Self::Tls(plain) => Some(&mut plain.0),
            Self::Upgrade(mid) => Some(&mut mid.get_mut().get_mut().0),
            Self::Open(ws, _) => Some(&mut ws.get_mut().0),
            Self::Closed => None,
        }
    }
}

struct Conn {
    stage: Stage,
    since_ms: u64,
    /// Bytes on their way, each with the time it arrives.
    up: VecDeque<(u64, Vec<u8>)>,
    down: VecDeque<(u64, Vec<u8>)>,
    /// The host's side has seen it end.
    gone: bool,
    /// The server has sent its Welcome.
    let_in: bool,
}

pub struct World {
    pub server: RefServer,
    pub now_ms: u64,
    pub rng: SmallRng,
    /// One way.
    pub delay_ms: u64,
    /// Largest piece the server's bytes come in; 0: as large as Node's.
    pub split: usize,
    /// New connections fail.
    pub down: bool,
    /// The server accepts, and says nothing more.
    pub silent: bool,
    /// The server opens the WebSocket and answers pings, and never a message.
    pub mute: bool,
    /// New connections get only X25519.
    pub classic: bool,
    /// The certificate that new connections get.
    pub shown: Shown,
    /// How each TLS handshake went that came to its end.
    pub handshakes: Vec<rustls::HandshakeKind>,
    pub pongs: usize,
    pub paths: BTreeMap<String, String>,
    pub statuses: Vec<String>,
    pub errors: Vec<String>,
    /// The call of the host, counted from here, that panics.
    pub panic_in: Option<u32>,
    pub events: Vec<Event>,
    /// Why the server ended each connection that it ended.
    pub ends: Vec<String>,
    pub debugs: Vec<String>,
    /// How long each session took from the server accepting its connection to its Welcome.
    pub openings: Vec<u64>,
    pub attempts: Vec<u64>,
    /// Most bytes the plugin was given in one call of `poll`.
    pub received: usize,
    conns: BTreeMap<Socket, Conn>,
    next: Socket,
}

impl World {
    pub fn new(seed: u64) -> Self {
        let mut server = RefServer::new(HOSTNAME, GRANT);
        server.set_clock(UTC_MS);
        Self {
            server,
            now_ms: 0,
            rng: SmallRng::seed_from_u64(seed),
            delay_ms: 0,
            split: 0,
            down: false,
            silent: false,
            mute: false,
            classic: false,
            shown: Shown::Good,
            handshakes: Vec::new(),
            pongs: 0,
            paths: [("uuid".into(), "\"urn:mrn:signalk:uuid:own\"".into())].into(),
            statuses: Vec::new(),
            errors: Vec::new(),
            panic_in: None,
            events: Vec::new(),
            ends: Vec::new(),
            debugs: Vec::new(),
            openings: Vec::new(),
            attempts: Vec::new(),
            received: 0,
            conns: BTreeMap::new(),
            next: 0,
        }
    }

    pub fn status(&self) -> &str {
        self.statuses.last().map_or("", String::as_str)
    }

    pub fn open_connections(&self) -> usize {
        let open = |c: &&Conn| !c.gone && !matches!(c.stage, Stage::Closed);
        self.conns.values().filter(open).count()
    }

    /// Cut every connection: what is on its way is lost.
    pub fn cut(&mut self) {
        for conn in self.conns.values_mut() {
            Self::end(&mut self.server, conn);
            conn.up.clear();
            conn.down.clear();
            conn.gone = true;
        }
    }

    fn end(server: &mut RefServer, conn: &mut Conn) {
        if let Stage::Open(_, sid) = std::mem::replace(&mut conn.stage, Stage::Closed) {
            server.disconnect(sid);
        }
    }

    pub fn advance(&mut self, ms: u64) {
        let end = self.now_ms + ms;
        loop {
            // The server answers when something arrives, and not when the test looks.
            let arrivals = self.conns.values().filter_map(|c| c.up.front());
            let next = arrivals.map(|(at, _)| *at).min().unwrap_or(end);
            self.now_ms = next.clamp(self.now_ms, end);
            self.server.set_clock(UTC_MS + self.now_ms);
            self.serve();
            if self.now_ms == end {
                break;
            }
        }
    }

    pub fn backup(&mut self) {
        for (sid, message) in self.server.advance_backup() {
            self.tell(sid, &message);
        }
        self.serve();
    }

    /// Send what the server has to say outside an answer.
    pub fn tell(&mut self, sid: SessionId, message: &Envelope) {
        for conn in self.conns.values_mut() {
            if let Stage::Open(ws, of) = &mut conn.stage
                && *of == sid
            {
                ws.send(Message::binary(message.encode_to_vec())).unwrap();
            }
        }
    }

    /// The key exchange of each connection that is up.
    pub fn groups(&mut self) -> Vec<rustls::NamedGroup> {
        let tls = self.conns.values_mut().filter_map(|c| c.stage.tls());
        tls.filter_map(|t| Some(t.negotiated_key_exchange_group()?.name()))
            .collect()
    }

    pub fn ping(&mut self) {
        self.say(&Message::Ping(vec![7; 4].into()));
    }

    /// Send a WebSocket message on every open connection.
    pub fn say(&mut self, message: &Message) {
        for conn in self.conns.values_mut() {
            if let Stage::Open(ws, _) = &mut conn.stage {
                // Sending a Close gives an error: the connection is then closed.
                let _ = ws.send(message.clone());
            }
        }
        self.serve();
    }

    fn serve(&mut self) {
        let now = self.now_ms;
        let mut out = Vec::new();
        for (&socket, conn) in &mut self.conns {
            let late = !conn.let_in && now >= conn.since_ms + self.delay_ms + LOGIN_MS;
            if late && !self.silent && !self.mute {
                Self::end(&mut self.server, conn);
            }
            let mut open = !matches!(conn.stage, Stage::Closed);
            while conn.up.front().is_some_and(|(at, _)| *at <= now) {
                let (_, bytes) = conn.up.pop_front().unwrap();
                if !open || self.silent {
                    continue;
                }
                let mut rest = &bytes[..];
                while open && !rest.is_empty() {
                    let Some(tls) = conn.stage.tls() else { break };
                    let shaking = tls.is_handshaking();
                    tls.read_tls(&mut rest).unwrap();
                    if let Err(e) = tls.process_new_packets() {
                        self.ends.push(format!("TLS: {e}"));
                        open = false;
                    }
                    if shaking && !tls.is_handshaking() {
                        self.handshakes.extend(tls.handshake_kind());
                    }
                    let before = self.events.len();
                    let (stage, still) = answer(
                        std::mem::replace(&mut conn.stage, Stage::Closed),
                        &mut self.server,
                        &mut self.events,
                        self.mute,
                        &mut self.pongs,
                    );
                    let mut new = self.events[before..].iter();
                    if new.any(|e| matches!(e, Event::Welcome { .. })) {
                        conn.let_in = true;
                        self.openings
                            .push(now.saturating_sub(conn.since_ms + self.delay_ms));
                    }
                    if !still {
                        self.ends.push("the server closed".into());
                    }
                    conn.stage = stage;
                    open &= still;
                }
            }
            if let Some(tls) = conn.stage.tls() {
                let mut bytes = Vec::new();
                while tls.wants_write() {
                    tls.write_tls(&mut bytes).unwrap();
                }
                if !bytes.is_empty() {
                    out.push((socket, bytes));
                }
            }
            if !open {
                Self::end(&mut self.server, conn);
            }
        }
        for (socket, bytes) in out {
            let mut rest = &bytes[..];
            while !rest.is_empty() {
                let n = match self.split {
                    0 => NODE_CHUNK,
                    most => self.rng.gen_range(1..=most),
                };
                let n = n.min(rest.len());
                let conn = self.conns.get_mut(&socket).unwrap();
                conn.down
                    .push_back((now + self.delay_ms, rest[..n].to_vec()));
                rest = &rest[n..];
            }
        }
    }
}

/// What the server does with the bytes it has decrypted. False: it closes.
fn answer(
    mut stage: Stage,
    server: &mut RefServer,
    events: &mut Vec<Event>,
    mute: bool,
    pongs: &mut usize,
) -> (Stage, bool) {
    loop {
        stage = match stage {
            Stage::Tls(plain) if plain.0.is_handshaking() => return (Stage::Tls(plain), true),
            Stage::Tls(plain) => match tungstenite::accept(plain) {
                Ok(ws) => opened(ws, server),
                Err(HandshakeError::Interrupted(mid)) => return (Stage::Upgrade(mid), true),
                Err(e) => panic!("the plugin's upgrade: {e}"),
            },
            Stage::Upgrade(mid) => match mid.handshake() {
                Ok(ws) => opened(ws, server),
                Err(HandshakeError::Interrupted(mid)) => return (Stage::Upgrade(mid), true),
                Err(e) => panic!("the plugin's upgrade: {e}"),
            },
            Stage::Open(mut ws, sid) => match ws.read() {
                Ok(Message::Binary(_)) if mute => Stage::Open(ws, sid),
                Ok(Message::Pong(_)) => {
                    *pongs += 1;
                    Stage::Open(ws, sid)
                }
                Ok(Message::Binary(bytes)) => {
                    let message = Envelope::decode(&bytes[..]).unwrap();
                    let was_frame = matches!(message.body, Some(Body::Frame(_)));
                    let reply = server.on_message(sid, message);
                    if was_frame && reply.close {
                        events.push(Event::ClosedOnFrame { device: 0 });
                    }
                    for m in &reply.out {
                        if let Some(Body::Welcome(w)) = &m.body {
                            events.push(Event::Welcome {
                                device_id: DEVICE,
                                epoch: w.epoch.clone(),
                            });
                        }
                    }
                    let mut closed = reply.close;
                    for m in reply.out {
                        // An error: this side has said Close.
                        closed |= ws.send(Message::binary(m.encode_to_vec())).is_err();
                    }
                    if closed {
                        return (Stage::Open(ws, sid), false);
                    }
                    Stage::Open(ws, sid)
                }
                Ok(_) => Stage::Open(ws, sid),
                Err(tungstenite::Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => {
                    return (Stage::Open(ws, sid), true);
                }
                Err(_) => return (Stage::Open(ws, sid), false),
            },
            Stage::Closed => return (Stage::Closed, false),
        };
    }
}

fn opened(ws: WebSocket<Plain>, server: &mut RefServer) -> Stage {
    let label = b"EXPORTER-Channel-Binding";
    let binding = ws.get_ref().0.export_keying_material([0; 32], label, None);
    let sid = server.connect(binding.unwrap());
    Stage::Open(Box::new(ws), sid)
}

impl World {
    fn hit(&mut self) {
        match &mut self.panic_in {
            Some(0) => {
                self.panic_in = None;
                panic!("planted");
            }
            Some(n) => *n -= 1,
            None => {}
        }
    }
}

impl Host for World {
    fn random(&mut self) -> u32 {
        self.rng.r#gen()
    }
    fn debug(&mut self, text: &str) {
        self.hit();
        self.debugs.push(text.into());
    }
    fn status(&mut self, text: &str) {
        self.hit();
        self.statuses.push(text.into());
    }
    /// Shown also if the call then panics: what a plugin said last is what the owner sees.
    fn error(&mut self, text: &str) {
        self.errors.push(text.into());
        self.hit();
    }
    fn self_path(&mut self, path: &str) -> Option<String> {
        self.hit();
        self.paths.get(path).cloned()
    }
    fn connect(&mut self, address: &str, port: u16) -> Option<Socket> {
        self.hit();
        assert_eq!((address, port), (HOSTNAME, 443));
        self.attempts.push(self.now_ms);
        self.next += 1;
        let config = match self.shown {
            Shown::Good if self.classic => &certs().classic,
            Shown::Good => &certs().server,
            Shown::OtherNames => &certs().other_names,
            Shown::Expired => &certs().expired,
            Shown::NotYetValid => &certs().not_yet_valid,
        };
        let mut tls = ServerConnection::new(config.clone()).unwrap();
        // Or a message of more than 64 KiB would be sent in part.
        tls.set_buffer_limit(None);
        let conn = Conn {
            stage: Stage::Tls(Plain(tls)),
            since_ms: self.now_ms,
            up: VecDeque::new(),
            down: VecDeque::new(),
            gone: self.down,
            let_in: false,
        };
        self.conns.insert(self.next, conn);
        Some(self.next)
    }
    fn connected(&mut self, socket: Socket) -> Connected {
        self.hit();
        match self.conns.get(&socket) {
            Some(c) if !c.gone && self.now_ms < c.since_ms + 2 * self.delay_ms => Connected::NotYet,
            // As SignalK: once the other side has closed, what was waiting is lost.
            Some(c) if c.gone || matches!(c.stage, Stage::Closed) => Connected::Gone,
            Some(_) => Connected::Yes,
            None => Connected::Gone,
        }
    }
    fn send(&mut self, socket: Socket, bytes: &[u8]) {
        self.hit();
        let at = self.now_ms + self.delay_ms;
        if let Some(c) = self.conns.get_mut(&socket).filter(|c| !c.gone) {
            c.up.push_back((at, bytes.to_vec()));
        }
    }
    fn receive(&mut self, socket: Socket, buf: &mut [u8]) -> usize {
        self.hit();
        let now = self.now_ms;
        let conn = self.conns.get_mut(&socket);
        let Some(c) = conn.filter(|c| !c.gone && !matches!(c.stage, Stage::Closed)) else {
            return 0;
        };
        if c.down.front().is_none_or(|(at, _)| *at > now) {
            return 0;
        }
        match c.down.pop_front() {
            Some((_, chunk)) => {
                assert!(chunk.len() <= buf.len(), "the host would cut this chunk");
                buf[..chunk.len()].copy_from_slice(&chunk);
                self.received += chunk.len();
                chunk.len()
            }
            None => 0,
        }
    }
    fn close(&mut self, socket: Socket) {
        self.hit();
        if let Some(mut conn) = self.conns.remove(&socket) {
            Self::end(&mut self.server, &mut conn);
        }
    }
}

/// A delta of the own vessel with one value.
pub fn delta(source: &str, path: &str, value: &str) -> String {
    format!(
        r#"{{"context":"vessels.urn:mrn:signalk:uuid:own","updates":[{{"$source":"{source}","values":[{{"path":"{path}","value":{value}}}]}}]}}"#
    )
}
