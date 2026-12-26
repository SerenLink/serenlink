//! Operations, scenarios and the seeded generators that make them.
//!
//! `Op`'s `Debug` output is valid Rust under
//! `use sl_hunt::op::{Dir::*, Edge::*, FrameDamage::*, Op::*};`, so a shrunk scenario prints as a
//! test.
use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use sl_proto::frame::MAX_FRAME_BYTES;
use sl_proto::wire::MIN_FRAME_CHARGE;

/// Direction of a link queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    /// Device to server.
    Up,
    /// Server to device.
    Down,
}

/// How `Op::DamageFrame` damages a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameDamage {
    /// A bit of the signed bytes flips and the message's check stays as it was, as damage on the
    /// way does: the server keeps nothing and closes the session.
    Envelope,
    /// A bit of the signature is wrong.
    Signature,
    /// The frame names a compression no server has, and is signed so.
    Codec,
    /// The message names a first sequence one above the frame's.
    OuterFirst,
    /// The message names an end one below the frame's, or one above where the frame ends on an
    /// odd sequence.
    OuterEnd,
    /// The message names another chain than the frame's.
    OuterChain,
}

impl FrameDamage {
    pub const ALL: [FrameDamage; 6] = [
        FrameDamage::Envelope,
        FrameDamage::Signature,
        FrameDamage::Codec,
        FrameDamage::OuterFirst,
        FrameDamage::OuterEnd,
        FrameDamage::OuterChain,
    ];
}

/// An end of a log record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edge {
    Header,
    Trailer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// The device records `seconds` of the standard signal mix.
    Record { dev: usize, seconds: u32 },
    /// Seal every open block.
    Flush { dev: usize },
    /// Open a connection (closing any current one). The Hello waits in the up queue.
    Connect { dev: usize },
    /// Deliver up to `n` queued messages one way. `Up` first adds what the device has to send.
    Deliver { dev: usize, dir: Dir, n: u32 },
    /// Deliver both ways until nothing is left to say.
    Pump { dev: usize },
    /// The connection breaks: everything in flight is lost.
    Cut { dev: usize },
    /// Power fails once `after_bytes` more bytes reach storage.
    PowerCut { dev: usize, after_bytes: u64 },
    /// The device restarts cleanly.
    Reboot { dev: usize },
    /// Flip a bit of stored data in class `class` (0..3), at `at` modulo what it holds.
    Corrupt { dev: usize, class: u8, at: u64 },
    /// The monotonic clock jumps forward.
    JumpClock { dev: usize, ms: u64 },
    /// The server finishes a backup and acks connected devices.
    Backup,
    /// The server is restored from its last backup; every session drops.
    Restore,
    /// The server restarts without losing data; every session drops.
    ServerRestart,
    /// The server changes the device's state (`DeviceState` as i32); its session closes.
    SetState { dev: usize, state: i32 },
    /// A new device made from an image of `dev`'s storage, with the same identity.
    CloneDevice { dev: usize },
    /// Byzantine: the message at the head of a queue arrives twice.
    Duplicate { dev: usize, dir: Dir },
    /// Byzantine: the first two messages of a queue swap places.
    Reorder { dev: usize, dir: Dir },
    /// Byzantine: one bit of the message at the head of a queue flips.
    BitFlip { dev: usize, dir: Dir, at: u32 },
    /// Byzantine: a message sent earlier on this device's link, in any session, is sent again.
    Replay { dev: usize, dir: Dir, pick: u32 },
    /// Gateway only: the executor holds every commit until `ops` more ops have ended, this
    /// one included. Means nothing to the reference server.
    CommitDelay { ops: u32 },
    /// Gateway only: the next commit group holding a request of `dev`'s identity fails for
    /// that device, or (`all`) the next group fails whole.
    CommitFail { dev: usize, all: bool },
    /// Gateway only: the process dies. Core state is dropped and devices are loaded again at
    /// their next Hello; commits on their way land (`keep`) or not. Every session drops.
    GatewayCrash { keep: bool },
    /// Credits in flight: the device records, sends all it may at once and reads one message from the server
    /// per round, for `rounds` rounds, while the gateway holds its commits and applies them
    /// every `release` rounds and at the end. The server's Credits queue on the link while
    /// the device spends what it has. Gateway only, because it holds commits; on the
    /// reference server, which commits at once, it is the same exchange without the backlog.
    SlowRead {
        dev: usize,
        rounds: u32,
        release: u32,
    },
    /// A man in the middle: the device and the server each see a connection, but over two
    /// different TLS channels. Every message is forwarded unchanged.
    Relay { dev: usize },
    /// A server with a certificate from no trusted release key sends the device a Challenge,
    /// then a Welcome claiming every class backed up to the device's end.
    ForgedServer { dev: usize },
    /// Control lane: the server publishes the next version of `ArtifactKind::ALL[kind % 4]`,
    /// signed by the test release key, its body decided by kind and version alone. A trust
    /// store keeps that key.
    Publish { kind: u8 },
    /// The fleet default of `RELEASE_KINDS[kind % 3]` becomes its newest published version, or
    /// (`!set`) is dropped.
    Fleet { kind: u8, set: bool },
    /// `dev` is pinned to the newest published version of `RELEASE_KINDS[kind % 3]`, or
    /// (`!set`) unpinned.
    Pin { dev: usize, kind: u8, set: bool },
    /// `dev` is pinned to the newest configuration published.
    ConfigSet { dev: usize },
    /// A byzantine server: an Offer joins the down queue, holding the last genuine offer and a
    /// manifest signed by a key no store holds, of an older version, for other hardware or for
    /// an oversize body (`how % 4`). Skipped by the differential.
    ForgeOffer { dev: usize, how: u8 },
    /// A byzantine server: a Chunk with corrupt bytes, the wrong offset, or running past the
    /// body or `MAX_CHUNK` (`how % 3`), made from the first Chunk in the down queue or, if none,
    /// answering the device's last Fetch. Skipped by the differential.
    ForgeChunk { dev: usize, how: u8 },
    /// `dev`'s sink loses its partial downloads at its next power cut.
    SinkLoss { dev: usize },
    /// `dev`'s sink defers every apply from now on, or stops deferring.
    Defer { dev: usize, on: bool },
    /// `dev`'s gates open: every deferred apply is made active, or fails if its body is gone.
    FinishDeferred { dev: usize },
    /// A release-key rotation: the server publishes the next trust store, which adds release
    /// key 2, then the next version of `ROTATED_KINDS[kind % 2]` signed by key 2, and makes both
    /// the fleet defaults, the store first. Every trust store published after it keeps key 2.
    Rotate { kind: u8 },
    /// The next good frame in `device`'s up queue is damaged: one that waits there, once the
    /// device has queued what it has to send, or else the first to come. All but `Envelope`
    /// leave a check that holds, as from a faulty device.
    DamageFrame { device: usize, how: FrameDamage },
    /// `bits` bits (2 to 8) of one edge of the newest record of class `class % 3` rot. A
    /// scenario only ever rots one kind of edge, and `Corrupt` spares the other edge of a
    /// record this hit: with both gone, spec 4.1 accepts that the record is lost in silence.
    RotEdge {
        device: usize,
        class: u8,
        part: Edge,
        bits: u8,
    },
    /// The device restarts, the power is cut `bytes` bytes into what it writes at boot, and it
    /// restarts again.
    CutAtBoot { device: usize, bytes: u64 },
    /// The operator releases what is quarantined of `device` in class `class % 3`.
    ReleaseQuarantine { device: usize, class: u8 },
    /// From its next connection on, `device` speaks only protocol 1, which no server does, or
    /// (`!on`) the current one again.
    OldProtocol { device: usize, on: bool },
    /// A bit of the byte at `at` (modulo what class `class % 3` holds) reads wrong until `device`
    /// next restarts, and right again from then on: worn flash or a loose card, not rot.
    Misread { device: usize, class: u8, at: u64 },
}

impl Op {
    /// The variant name, used in failure signatures.
    pub fn kind(&self) -> &'static str {
        match self {
            Op::Record { .. } => "Record",
            Op::Flush { .. } => "Flush",
            Op::Connect { .. } => "Connect",
            Op::Deliver { .. } => "Deliver",
            Op::Pump { .. } => "Pump",
            Op::Cut { .. } => "Cut",
            Op::PowerCut { .. } => "PowerCut",
            Op::Reboot { .. } => "Reboot",
            Op::Corrupt { .. } => "Corrupt",
            Op::JumpClock { .. } => "JumpClock",
            Op::Backup => "Backup",
            Op::Restore => "Restore",
            Op::ServerRestart => "ServerRestart",
            Op::SetState { .. } => "SetState",
            Op::CloneDevice { .. } => "CloneDevice",
            Op::Duplicate { .. } => "Duplicate",
            Op::Reorder { .. } => "Reorder",
            Op::BitFlip { .. } => "BitFlip",
            Op::Replay { .. } => "Replay",
            Op::CommitDelay { .. } => "CommitDelay",
            Op::CommitFail { .. } => "CommitFail",
            Op::GatewayCrash { .. } => "GatewayCrash",
            Op::SlowRead { .. } => "SlowRead",
            Op::Relay { .. } | Op::ForgedServer { .. } => "Impostor",
            Op::Publish { .. } => "Publish",
            Op::Fleet { .. } => "Fleet",
            Op::Pin { .. } => "Pin",
            Op::ConfigSet { .. } => "ConfigSet",
            Op::ForgeOffer { .. } => "ForgeOffer",
            Op::ForgeChunk { .. } => "ForgeChunk",
            Op::SinkLoss { .. } => "SinkLoss",
            Op::Defer { .. } => "Defer",
            Op::FinishDeferred { .. } => "FinishDeferred",
            Op::Rotate { .. } => "Rotate",
            Op::DamageFrame { .. } => "DamageFrame",
            Op::RotEdge { .. } => "RotEdge",
            Op::CutAtBoot { .. } => "CutAtBoot",
            Op::ReleaseQuarantine { .. } => "ReleaseQuarantine",
            Op::OldProtocol { .. } => "OldProtocol",
            Op::Misread { .. } => "Misread",
        }
    }

    pub fn is_byzantine(&self) -> bool {
        matches!(
            self,
            Op::Duplicate { .. } | Op::Reorder { .. } | Op::BitFlip { .. } | Op::Replay { .. }
        )
    }

    /// Ops only a server with a commit pipeline has. The reference server ignores them, and
    /// the differential does not compare a scenario that holds one.
    pub fn is_gateway_only(&self) -> bool {
        matches!(
            self,
            Op::CommitDelay { .. }
                | Op::CommitFail { .. }
                | Op::GatewayCrash { .. }
                | Op::SlowRead { .. }
        )
    }

    /// A byzantine server's control-lane message, which only the driver makes: the
    /// differential skips the op on both servers.
    pub fn is_forged_control(&self) -> bool {
        matches!(self, Op::ForgeOffer { .. } | Op::ForgeChunk { .. })
    }

    /// Smaller versions of this op, for shrinking.
    pub fn smaller(&self) -> Vec<Op> {
        let mut out = Vec::new();
        match *self {
            Op::Record { dev, seconds } if seconds > 1 => {
                out.push(Op::Record { dev, seconds: 1 });
                out.push(Op::Record {
                    dev,
                    seconds: seconds / 2,
                });
            }
            Op::Deliver { dev, dir, n } if n > 1 => out.push(Op::Deliver { dev, dir, n: 1 }),
            Op::PowerCut { dev, after_bytes } if after_bytes > 0 => {
                out.push(Op::PowerCut {
                    dev,
                    after_bytes: 0,
                });
                out.push(Op::PowerCut {
                    dev,
                    after_bytes: after_bytes / 2,
                });
            }
            Op::JumpClock { dev, ms } if ms > 1 => out.push(Op::JumpClock { dev, ms: ms / 2 }),
            Op::Corrupt { dev, class, at } if at > 0 => out.push(Op::Corrupt {
                dev,
                class,
                at: at / 2,
            }),
            Op::Misread { device, class, at } if at > 0 => out.push(Op::Misread {
                device,
                class,
                at: at / 2,
            }),
            Op::RotEdge {
                device,
                class,
                part,
                bits,
            } if bits > 2 => out.push(Op::RotEdge {
                device,
                class,
                part,
                bits: 2,
            }),
            Op::CutAtBoot { device, bytes } if bytes > 0 => {
                out.push(Op::CutAtBoot { device, bytes: 0 });
                out.push(Op::CutAtBoot {
                    device,
                    bytes: bytes / 2,
                });
            }
            Op::CommitDelay { ops } if ops > 1 => out.push(Op::CommitDelay { ops: 1 }),
            Op::SlowRead {
                dev,
                rounds,
                release,
            } if rounds > 1 => {
                out.push(Op::SlowRead {
                    dev,
                    rounds: rounds / 2,
                    release,
                });
            }
            _ => {}
        }
        out
    }
}

/// Which attack surface a generated scenario leans on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    /// The everyday life of a boat: record, connect, cut, pump, power cuts, backup, restore.
    Baseline,
    /// Baseline plus cuts and partial delivery at every message boundary.
    Link,
    /// Link plus duplicated, reordered, corrupted and replayed messages.
    Byzantine,
    /// Power cuts mid-write, flash corruption, tiny stores, both compressions.
    Storage,
    /// Cloned devices, epoch churn, restores.
    Identity,
    /// All of the above.
    Everything,
    /// The gateway's own faults (delayed and failed commits, crashes) over link faults,
    /// backups, restores and the odd clone. Run it with `--server gateway`.
    Gateway,
    /// Delayed and failed commits over honest traffic, link faults and backups, with nothing
    /// that may raise an alert (no restore, clone, crash, corruption or byzantine op), so
    /// `UnexpectedAlert` is checked. Run it with `--server gateway`; parsed as `gateway-quiet`.
    GatewayQuiet,
    /// Credits in flight (`SlowRead`) over long offline recording, with delayed commits and
    /// link cuts, a small grant, and nothing that may make an honest frame unacceptable, so
    /// `CreditClose` is checked. Run it with `--server gateway`. Numbered 9, not 8: a profile's
    /// number is part of its seeds (`generate`), and number 8 is retired.
    Credit = 9,
    /// Impostors (`Relay`, `ForgedServer`) among link faults, byzantine messages, power cuts,
    /// reboots, backups and restores, so one can arrive with the device in any state.
    /// `ImpostorAccepted` is checked after every op. Parsed as `server-identity`.
    ServerIdentity,
    /// The control lane: publishing, fleet defaults, pins and configuration, forged offers
    /// and chunks, sink loss and deferred applies, among link cuts, power cuts, reboots,
    /// backups, restores and server restarts. `BadApply` is checked after every op and
    /// `OfferStuck` after the heal.
    Control,
}

impl Profile {
    pub const ALL: [Profile; 11] = [
        Profile::Baseline,
        Profile::Link,
        Profile::Byzantine,
        Profile::Storage,
        Profile::Identity,
        Profile::Everything,
        Profile::Gateway,
        Profile::GatewayQuiet,
        Profile::Credit,
        Profile::ServerIdentity,
        Profile::Control,
    ];

    /// By name, ignoring case and any `-` or `_`: `gateway-quiet` is `GatewayQuiet`.
    pub fn parse(s: &str) -> Option<Profile> {
        let s: String = s.chars().filter(|c| *c != '-' && *c != '_').collect();
        Profile::ALL
            .into_iter()
            .find(|p| format!("{p:?}").eq_ignore_ascii_case(&s))
    }

    /// Whether the profile generates ops only the gateway has.
    pub fn has_gateway_ops(self) -> bool {
        matches!(
            self,
            Profile::Gateway | Profile::GatewayQuiet | Profile::Credit
        )
    }

    /// The upload allowance the server grants per class. The credit profile's is small, so
    /// a device runs it down within a few frames.
    pub fn grant(self) -> [u64; 3] {
        match self {
            Profile::Credit => [CREDIT_GRANT; 3],
            _ => GRANT,
        }
    }

    /// The quarantined bytes a server keeps per device and class before the class gets no more
    /// credit. Where frames are damaged it is so small that a frame or two fill it.
    pub fn quarantine_quota(self) -> u64 {
        match self {
            Profile::Byzantine | Profile::Storage | Profile::Everything => SMALL_QUARANTINE,
            _ => QUARANTINE_QUOTA,
        }
    }
}

/// Everything needed to replay a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scenario {
    pub profile: Profile,
    pub devices: usize,
    /// Log capacity of every device, in bytes.
    pub capacity: u64,
    pub zstd: bool,
    pub ops: Vec<Op>,
}

/// Upload allowance the server grants per class at the start of a session.
pub const GRANT: [u64; 3] = [64 * 1024; 3];
/// The credit profile's allowance per class: one and a half times the least a frame is charged,
/// so that two small frames take a device from credit to below zero.
pub const CREDIT_GRANT: u64 = MIN_FRAME_CHARGE + MIN_FRAME_CHARGE / 2;

/// The quarantine quota of a server in service, and the hunt's where frames are damaged: room for
/// one whole frame, which is what a server asks for before it gives credit, and 1 KiB.
pub const QUARANTINE_QUOTA: u64 = 8 << 20;
pub const SMALL_QUARANTINE: u64 = MAX_FRAME_BYTES as u64 + 1024;

/// Most devices a scenario may reach through `CloneDevice`.
pub const MAX_DEVICES: usize = 6;

/// Generation knobs. `None` lets the profile choose.
#[derive(Clone, Debug, Default)]
pub struct GenOptions {
    pub steps: Option<usize>,
    pub devices: Option<usize>,
    pub capacity: Option<u64>,
    /// Op families never to generate, by name (see `FAMILIES`). Used to step around a
    /// finding that would otherwise mask everything behind it.
    pub without: Vec<String>,
}

/// Op family names, in the order of `weights`. Each is an `Op::kind`; `Byzantine` covers
/// all four byzantine ops and `Impostor` both impostors. Families are only ever appended, with
/// weight zero in every existing profile that does not need them, so its seeds keep generating
/// the scenarios they always did; giving one a weight changes every seed of that profile
/// (`HUNTING.md`, "Replay"). `DecoderRun` is a retired family: its slot stays, and generates nothing.
pub const FAMILIES: [&str; 38] = [
    "Record",
    "Flush",
    "Connect",
    "Deliver",
    "Pump",
    "Cut",
    "PowerCut",
    "Reboot",
    "Corrupt",
    "JumpClock",
    "Backup",
    "Restore",
    "ServerRestart",
    "SetState",
    "CloneDevice",
    "Byzantine",
    "CommitDelay",
    "CommitFail",
    "GatewayCrash",
    "DecoderRun",
    "SlowRead",
    "Impostor",
    "Publish",
    "Fleet",
    "Pin",
    "ConfigSet",
    "ForgeOffer",
    "ForgeChunk",
    "SinkLoss",
    "Defer",
    "FinishDeferred",
    "Rotate",
    "DamageFrame",
    "RotEdge",
    "CutAtBoot",
    "ReleaseQuarantine",
    "OldProtocol",
    "Misread",
];

/// Relative weights of op families per profile, in the order of `FAMILIES`.
fn weights(profile: Profile) -> [u32; 38] {
    let mut all = [0; 38];
    all[..32].copy_from_slice(&first_weights(profile));
    // DamageFrame, RotEdge, CutAtBoot, ReleaseQuarantine, OldProtocol, Misread.
    all[32..].copy_from_slice(&match profile {
        Profile::Byzantine => [8, 1, 1, 3, 2, 0],
        Profile::Storage => [2, 5, 5, 1, 1, 6],
        Profile::Everything => [3, 3, 3, 2, 2, 3],
        _ => [0; 6],
    });
    all
}

/// The weights of the first 32 families.
fn first_weights(profile: Profile) -> [u32; 32] {
    match profile {
        Profile::Baseline => [
            50, 0, 12, 0, 18, 8, 6, 0, 0, 0, 6, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ],
        Profile::Link => [
            35, 2, 12, 25, 8, 12, 2, 0, 0, 0, 6, 3, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ],
        Profile::Byzantine => [
            30, 2, 10, 20, 6, 8, 2, 0, 0, 0, 5, 2, 1, 0, 0, 14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ],
        Profile::Storage => [
            40, 4, 10, 6, 12, 4, 14, 4, 6, 2, 6, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ],
        Profile::Identity => [
            35, 2, 12, 10, 12, 6, 3, 2, 2, 0, 6, 4, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ],
        Profile::Everything => [
            35, 2, 10, 14, 10, 8, 6, 2, 3, 1, 6, 3, 2, 2, 2, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ],
        Profile::Gateway => [
            35, 2, 12, 18, 10, 8, 2, 0, 0, 0, 6, 2, 1, 1, 1, 0, 6, 4, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ],
        Profile::GatewayQuiet => [
            35, 2, 12, 18, 10, 8, 2, 0, 0, 0, 6, 0, 1, 0, 0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ],
        Profile::Credit => [
            40, 3, 8, 10, 6, 4, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 4, 0, 0, 0, 14, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ],
        Profile::ServerIdentity => [
            35, 2, 12, 12, 12, 6, 2, 2, 0, 0, 6, 2, 1, 0, 0, 4, 0, 0, 0, 0, 0, 10, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0,
        ],
        Profile::Control => [
            20, 2, 8, 14, 12, 6, 3, 2, 0, 0, 4, 2, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 6, 5, 3, 3, 4, 4,
            2, 2, 2, 3,
        ],
    }
}

fn pick(rng: &mut SmallRng, weights: &[u32]) -> usize {
    let total: u32 = weights.iter().sum();
    let mut r = rng.gen_range(0..total);
    for (i, w) in weights.iter().enumerate() {
        if r < *w {
            return i;
        }
        r -= w;
    }
    unreachable!("weights sum to total")
}

/// `Publish` and `Rotate` once held a body size. It is still drawn, and not used, so that every
/// seed goes on standing for the same ops.
fn unused_size(rng: &mut SmallRng) {
    let _: u32 = rng.gen_range(0..48);
}

/// The scenario a profile and seed stand for. The same inputs always give the same scenario.
pub fn generate(profile: Profile, seed: u64, opts: &GenOptions) -> Scenario {
    let mut rng = SmallRng::seed_from_u64(seed ^ ((profile as u64) << 56));
    let steps = opts.steps.unwrap_or(400);
    let devices = opts.devices.unwrap_or(match profile {
        Profile::Identity => 2,
        _ => 3,
    });
    let capacity = opts.capacity.unwrap_or_else(|| match profile {
        // Declarations keep 1.5 KiB of a log for themselves and a record costs 155 bytes, so the
        // smallest still has room for a few records.
        Profile::Storage => [6 << 10, 16 << 10, 64 << 10, 64 << 20][rng.gen_range(0..4)],
        Profile::Everything => [16 << 10, 64 << 20][rng.gen_range(0..2)],
        _ => 64 << 20,
    });
    let zstd = match profile {
        Profile::Storage | Profile::Everything => rng.gen_bool(0.5),
        _ => true,
    };
    let mut w = weights(profile);
    for (i, name) in FAMILIES.iter().enumerate() {
        if opts.without.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            w[i] = 0;
        }
    }
    if w.iter().all(|x| *x == 0) {
        w[0] = 1;
    }
    let mut n_dev = devices;
    let mut edge = None;
    let mut ops = Vec::with_capacity(steps);
    for _ in 0..steps {
        let dev = rng.gen_range(0..n_dev);
        let dir = if rng.gen_bool(0.5) {
            Dir::Up
        } else {
            Dir::Down
        };
        let op = match pick(&mut rng, &w) {
            0 => Op::Record {
                dev,
                seconds: rng.gen_range(1..30),
            },
            1 => Op::Flush { dev },
            2 => Op::Connect { dev },
            3 => Op::Deliver {
                dev,
                dir,
                n: rng.gen_range(1..4),
            },
            4 => Op::Pump { dev },
            5 => Op::Cut { dev },
            6 => Op::PowerCut {
                dev,
                after_bytes: rng.gen_range(0..400),
            },
            7 => Op::Reboot { dev },
            8 => Op::Corrupt {
                dev,
                class: rng.gen_range(0..3),
                at: rng.gen_range(0..1 << 20),
            },
            9 => Op::JumpClock {
                dev,
                ms: rng.gen_range(1..86_400_000),
            },
            10 => Op::Backup,
            11 => Op::Restore,
            12 => Op::ServerRestart,
            13 => Op::SetState {
                dev,
                // 4 took the place of a second 1, and a stolen device uploads as an active one
                // does (spec 5.4): a seed from before it still gives the same uploads.
                state: [1, 4, 2, 3, 0][rng.gen_range(0..5)],
            },
            14 if n_dev < MAX_DEVICES => {
                n_dev += 1;
                Op::CloneDevice { dev }
            }
            14 => Op::Pump { dev },
            15 => match rng.gen_range(0..4) {
                0 => Op::Duplicate { dev, dir },
                1 => Op::Reorder { dev, dir },
                2 => Op::BitFlip {
                    dev,
                    dir,
                    at: rng.gen_range(0..4096),
                },
                _ => Op::Replay {
                    dev,
                    dir,
                    pick: rng.gen_range(0..1024),
                },
            },
            16 => Op::CommitDelay {
                ops: rng.gen_range(1..5),
            },
            17 => Op::CommitFail {
                dev,
                all: rng.gen_bool(0.25),
            },
            18 => Op::GatewayCrash {
                keep: rng.gen_bool(0.5),
            },
            19 => unreachable!("a retired family has weight zero in every profile"),
            20 => Op::SlowRead {
                dev,
                rounds: rng.gen_range(1..400),
                release: rng.gen_range(1..64),
            },
            21 => {
                if rng.gen_bool(0.5) {
                    Op::Relay { dev }
                } else {
                    Op::ForgedServer { dev }
                }
            }
            22 => {
                let kind = rng.gen_range(0..4);
                unused_size(&mut rng);
                Op::Publish { kind }
            }
            23 => Op::Fleet {
                kind: rng.gen_range(0..3),
                set: rng.gen_bool(0.8),
            },
            24 => Op::Pin {
                dev,
                kind: rng.gen_range(0..3),
                set: rng.gen_bool(0.6),
            },
            25 => Op::ConfigSet { dev },
            26 => Op::ForgeOffer {
                dev,
                how: rng.r#gen(),
            },
            27 => Op::ForgeChunk {
                dev,
                how: rng.r#gen(),
            },
            28 => Op::SinkLoss { dev },
            29 => Op::Defer {
                dev,
                on: rng.gen_bool(0.5),
            },
            30 => Op::FinishDeferred { dev },
            31 => {
                let kind = rng.gen_range(0..2);
                unused_size(&mut rng);
                Op::Rotate { kind }
            }
            32 => Op::DamageFrame {
                device: dev,
                how: FrameDamage::ALL[rng.gen_range(0..6)],
            },
            33 => {
                let drawn = [Edge::Header, Edge::Trailer][rng.gen_range(0..2)];
                Op::RotEdge {
                    device: dev,
                    class: rng.gen_range(0..3),
                    part: *edge.get_or_insert(drawn),
                    bits: rng.gen_range(2..=8),
                }
            }
            34 => Op::CutAtBoot {
                device: dev,
                bytes: rng.gen_range(0..600),
            },
            35 => Op::ReleaseQuarantine {
                device: dev,
                class: rng.gen_range(0..3),
            },
            36 => Op::OldProtocol {
                device: dev,
                on: rng.gen_bool(0.5),
            },
            _ => Op::Misread {
                device: dev,
                class: rng.gen_range(0..3),
                at: rng.gen_range(0..1 << 20),
            },
        };
        ops.push(op);
    }
    Scenario {
        profile,
        devices,
        capacity,
        zstd,
        ops,
    }
}

impl Scenario {
    /// The scenario as a test that fails while the finding stands, on the reference server.
    pub fn to_test(&self, id: &str, invariant: &str) -> String {
        self.to_test_for(id, invariant, "sl_hunt::check(&s)")
    }

    /// The scenario as a test whose last statement is `check`, run against `s`.
    pub fn to_test_for(&self, id: &str, invariant: &str, check: &str) -> String {
        let name = format!(
            "{}_{}",
            id.to_lowercase().replace('-', "_"),
            invariant.to_lowercase()
        );
        let mut ops = String::new();
        for op in &self.ops {
            ops.push_str(&format!("            {op:?},\n"));
        }
        format!(
            "#[test]\n#[ignore = \"{id}\"]\nfn {name}() {{\n    #[allow(unused_imports)]\n    use sl_hunt::op::{{Dir::*, Edge::*, FrameDamage::*, Op::*, Profile, Scenario}};\n    \
             let s = Scenario {{\n        profile: Profile::{:?},\n        devices: {},\n        capacity: {},\n        \
             zstd: {},\n        ops: vec![\n{ops}        ],\n    }};\n    {check};\n}}\n",
            self.profile, self.devices, self.capacity, self.zstd
        )
    }
}
