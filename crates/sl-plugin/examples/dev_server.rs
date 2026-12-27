//! The reference server on a real port, for the plugin in a real SignalK. Never for real data: it
//! keeps everything in memory and signs with keys that anyone can read in this repository.
//!
//! `dev_server init DIR` makes what a development build of the plugin takes (`trust-store`,
//! `root.der`) and what the server presents (`cert.der`, `key.der`), for the name `localhost`.
//! `dev_server serve DIR PORT` listens on 127.0.0.1. A public key, in hex, in the file
//! `DIR/device` is let in as device `d1…d1`. Every second `DIR/state.json` says what it holds.
//! Like the gateway, it gives a connection 10 s to open a session, and pings it every 30 s.
use std::collections::BTreeMap;
use std::io;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use prost::Message as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{Value as Json, json};
use sl_plugin::shell::HARDWARE_ID;
use sl_proto::auth::KeySigner;
use sl_proto::device_cert::DeviceCert;
use sl_proto::ids::Class;
use sl_proto::value::Value;
use sl_proto::wire::{Body, DeviceState, Envelope};
use sl_server_core::store::Registration;
use sl_server_core::test_identity;
use sl_server_core::types::SessionId;
use sl_sim::refserver::RefServer;
use tungstenite::{Message, WebSocket};

const DEVICE: [u8; 16] = [0xd1; 16];
const NAME: &str = "localhost";
const OPEN: Duration = Duration::from_secs(10);
const PING: Duration = Duration::from_secs(30);

type Outbox = Arc<Mutex<Vec<(SessionId, Envelope)>>>;

fn now_ms() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    since.as_millis() as u64
}

fn init(dir: &Path) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(vec![]).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root = ca.self_signed(&ca_key).unwrap();
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![NAME.into()]).unwrap();
    let leaf = leaf.signed_by(&key, &Issuer::new(ca, ca_key)).unwrap();
    std::fs::create_dir_all(dir).unwrap();
    for (name, bytes) in [
        ("trust-store", test_identity::trust_store()),
        ("root.der", root.der().to_vec()),
        ("cert.der", leaf.der().to_vec()),
        ("key.der", key.serialize_der()),
    ] {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
}

fn tls(dir: &Path) -> Arc<ServerConfig> {
    let read = |name: &str| std::fs::read(dir.join(name)).unwrap();
    let chain = vec![CertificateDer::from(read("cert.der"))];
    let key = PrivateKeyDer::try_from(read("key.der")).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    Arc::new(config)
}

fn session(
    stream: TcpStream,
    tls: Arc<ServerConfig>,
    server: &Mutex<RefServer>,
    outbox: &Outbox,
) -> Result<(), Box<dyn std::error::Error>> {
    let accepted = Instant::now();
    stream.set_read_timeout(Some(OPEN))?;
    let stream = StreamOwned::new(ServerConnection::new(tls)?, stream);
    let mut ws = tungstenite::accept(stream).map_err(|e| e.to_string())?;
    let conn = &ws.get_ref().conn;
    let group = conn.negotiated_key_exchange_group().map(|g| g.name());
    let binding = conn.export_keying_material([0; 32], b"EXPORTER-Channel-Binding", None)?;
    println!("open after {:.1?}, {group:?}", accepted.elapsed());
    ws.get_ref()
        .sock
        .set_read_timeout(Some(Duration::from_millis(100)))?;
    let sid = server.lock().unwrap().connect(binding);
    let result = messages(&mut ws, sid, accepted, server, outbox);
    server.lock().unwrap().disconnect(sid);
    result
}

fn messages(
    ws: &mut WebSocket<StreamOwned<ServerConnection, TcpStream>>,
    sid: SessionId,
    accepted: Instant,
    server: &Mutex<RefServer>,
    outbox: &Outbox,
) -> Result<(), Box<dyn std::error::Error>> {
    let (mut welcomed, mut pinged) = (false, Instant::now());
    loop {
        if !welcomed && accepted.elapsed() > OPEN {
            return Err("no session after 10 s".into());
        }
        if pinged.elapsed() > PING {
            pinged = Instant::now();
            ws.send(Message::Ping(Default::default()))?;
        }
        let mine: Vec<Envelope> = {
            let mut outbox = outbox.lock().unwrap();
            let (mine, rest) = outbox.drain(..).partition(|(to, _)| *to == sid);
            *outbox = rest;
            mine.into_iter().map(|(_, m): (SessionId, _)| m).collect()
        };
        for m in mine {
            ws.send(Message::binary(m.encode_to_vec()))?;
        }
        match ws.read() {
            Ok(Message::Binary(bytes)) => {
                let message = Envelope::decode(&bytes[..])?;
                let reply = server.lock().unwrap().on_message(sid, message);
                for m in &reply.out {
                    if matches!(m.body, Some(Body::Welcome(_))) {
                        println!("welcome after {:.1?}", accepted.elapsed());
                        welcomed = true;
                    }
                    ws.send(Message::binary(m.encode_to_vec()))?;
                }
                if reply.close {
                    return Err("the server closed the session".into());
                }
            }
            Ok(_) => {}
            Err(tungstenite::Error::Io(e))
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(e) => return Err(e.to_string().into()),
        }
    }
}

/// Every value and gap the server holds.
fn state(server: &RefServer, registered: bool) -> Json {
    let (mut values, mut gaps, mut anchors) = (Vec::new(), Vec::new(), 0);
    if !registered {
        return json!({"values": values, "gaps": gaps, "alerts": []});
    }
    for class in Class::ALL {
        let mut paths: BTreeMap<(u32, u32), String> = BTreeMap::new();
        for b in server.stored(&DEVICE, class) {
            let block = &b.block;
            anchors += block.anchors.len();
            for d in &block.defines {
                paths.insert((block.boot_id, d.local_id), d.path.clone());
            }
            for g in &block.gaps {
                gaps.push(json!({
                    "class": g.lost_class, "records": g.lost_records,
                    "from": [g.from_boot, g.from_mono_ms], "to": [block.boot_id, g.to_mono_ms],
                }));
            }
            for column in &block.columns {
                let path = paths.get(&(block.boot_id, column.local_id));
                for (at, value) in &column.samples {
                    let value = match value {
                        Value::F64(v) => json!(v),
                        Value::Bool(v) => json!(v),
                        Value::Blob(b) => json!(String::from_utf8_lossy(b)),
                        Value::Position { lat_e7, lon_e7 } => json!([lat_e7, lon_e7]),
                        other => json!(format!("{other:?}")),
                    };
                    values.push(json!([class.index(), block.boot_id, at, path, value]));
                }
            }
        }
    }
    let alerts: Vec<String> = server.alerts.iter().map(|a| format!("{a:?}")).collect();
    let bytes: Vec<usize> = Class::ALL
        .map(|c| {
            server
                .frames(&DEVICE, c)
                .iter()
                .map(|f| f.frame.len())
                .sum()
        })
        .to_vec();
    json!({"values": values, "gaps": gaps, "anchors": anchors, "alerts": alerts, "bytes": bytes})
}

fn serve(dir: PathBuf, port: u16) {
    let tls = tls(&dir);
    let server = Arc::new(Mutex::new(RefServer::new(NAME, [4 << 20; 3])));
    let outbox: Outbox = Arc::default();
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    println!("listening on {}", listener.local_addr().unwrap());
    let (ticking, sending) = (server.clone(), outbox.clone());
    std::thread::spawn(move || {
        let mut known = None;
        for second in 0u64.. {
            std::thread::sleep(Duration::from_secs(1));
            let mut server = ticking.lock().unwrap();
            server.set_clock(now_ms());
            let key = std::fs::read_to_string(dir.join("device")).ok();
            let key = key.as_deref().and_then(|t| key_of(t.trim()));
            if key != known
                && let Some(public_key) = key
            {
                known = key;
                server.register(DEVICE, registration(public_key));
                println!("registered");
            }
            if second % 5 == 4 {
                sending.lock().unwrap().extend(server.advance_backup());
            }
            let text = state(&server, known.is_some()).to_string();
            drop(server);
            std::fs::write(dir.join("state.tmp"), text).unwrap();
            std::fs::rename(dir.join("state.tmp"), dir.join("state.json")).unwrap();
        }
    });
    for stream in listener.incoming() {
        let (tls, server, outbox) = (tls.clone(), server.clone(), outbox.clone());
        std::thread::spawn(move || {
            if let Err(e) = session(stream.unwrap(), tls, &server, &outbox) {
                println!("ended: {e}");
            }
        });
    }
}

fn key_of(hex: &str) -> Option<[u8; 32]> {
    let bytes: Option<Vec<u8>> = (0..32)
        .map(|i| u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok())
        .collect();
    bytes?.try_into().ok()
}

fn registration(public_key: [u8; 32]) -> Registration {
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

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["init", dir] => init(Path::new(dir)),
        ["serve", dir, port] => serve(dir.into(), port.parse().unwrap()),
        _ => {
            eprintln!("dev_server init DIR | dev_server serve DIR PORT");
            std::process::exit(2);
        }
    }
}
