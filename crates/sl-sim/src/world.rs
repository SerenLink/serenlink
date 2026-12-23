use std::collections::VecDeque;

use prost::Message;
use sl_proto::wire::{DeviceState, Envelope};
use sl_server_core::test_identity::registration;

use crate::boat::{Boat, HOSTNAME};
use crate::refserver::{RefServer, SessionId};
use crate::server::{NewServer, ProtocolServer};

/// Upload allowance the server grants per class at the start of a session.
const GRANT: [u64; 3] = [64 * 1024; 3];

/// Boats, a server, and the links between them.
pub struct World<S: ProtocolServer = RefServer> {
    pub server: S,
    pub boats: Vec<Boat>,
    links: Vec<Option<SessionId>>,
    /// Connections opened so far, so each gets its own channel binding.
    connections: u64,
    /// What the server has sent, once `record_sent` asks for it.
    sent: Option<Vec<Vec<u8>>>,
}

/// Send a message across the link as bytes, as a socket would.
fn over_the_wire(msg: Envelope) -> Envelope {
    Envelope::decode(msg.encode_to_vec().as_slice()).expect("an encoded envelope decodes")
}

impl<S: NewServer> World<S> {
    /// `n_boats` registered, active boats, each with `capacity` bytes of log storage.
    pub fn new(n_boats: usize, capacity: u64) -> Self {
        let mut server = S::with_grant(HOSTNAME, GRANT);
        let boats: Vec<Boat> = (0..n_boats as u32)
            .map(|i| Boat::new(i, capacity))
            .collect();
        for boat in &boats {
            let reg = registration(&boat.device_id, boat.public_key(), DeviceState::Active);
            server.register(boat.device_id, reg);
        }
        Self {
            server,
            links: vec![None; boats.len()],
            boats,
            connections: 0,
            sent: None,
        }
    }
}

impl<S: ProtocolServer> World<S> {
    /// Keep every message the server sends from now on, as the bytes it sends.
    pub fn record_sent(&mut self) {
        self.sent = Some(Vec::new());
    }

    /// What the server has sent since `record_sent`, in order, over every link. Where it closed
    /// a session there is an empty message.
    pub fn sent(&self) -> &[Vec<u8>] {
        self.sent.as_deref().unwrap_or_default()
    }

    fn note_sent(&mut self, out: &[Envelope], close: bool) {
        if let Some(sent) = &mut self.sent {
            sent.extend(out.iter().map(Envelope::encode_to_vec));
            if close {
                sent.push(Vec::new());
            }
        }
    }

    /// Add a boat without registering it, for a device that shares another's identity.
    pub fn add_unregistered(&mut self, boat: Boat) -> usize {
        self.boats.push(boat);
        self.links.push(None);
        self.boats.len() - 1
    }

    pub fn connect(&mut self, i: usize) {
        self.connect_until(i, |_| false);
    }

    /// As `connect`, but the link is cut as soon as the boat has taken a message from the
    /// server for which `cut` is true. Returns whether it was cut.
    pub fn connect_until(&mut self, i: usize, cut: impl FnMut(&Envelope) -> bool) -> bool {
        // The server's wall clock follows the first boat's: `SIM_EPOCH_MS` at its boot.
        let mono_ms = self.boats.first().map_or(0, |b| b.mono_ms);
        self.server.set_clock(crate::SIM_EPOCH_MS + mono_ms);
        self.disconnect(i);
        self.connections += 1;
        let binding = crate::binding(i as u32, self.connections);
        let Some(hello) = self.boats[i].connect(binding) else {
            return false;
        };
        self.links[i] = Some(self.server.connect(binding));
        self.exchange_until(i, vec![hello], cut)
    }

    /// The server's session for boat `i`, while it is connected.
    pub fn link(&self, i: usize) -> Option<SessionId> {
        self.links[i]
    }

    /// Hand the boats what the server sent outside their own exchanges (the Offers a fleet or
    /// device change causes), and let each talk until it has nothing more to say. Returns
    /// what was delivered, by boat.
    pub fn deliver_deferred(&mut self) -> Vec<(usize, Envelope)> {
        let mut delivered = Vec::new();
        for deferred in self.server.take_deferred() {
            self.note_sent(&deferred.out, deferred.close);
            let Some(i) = self
                .links
                .iter()
                .position(|link| *link == Some(deferred.sid))
            else {
                continue;
            };
            let mut out = Vec::new();
            for msg in deferred.out {
                delivered.push((i, msg.clone()));
                out.extend(self.boats[i].receive(over_the_wire(msg)));
            }
            if deferred.close {
                self.disconnect(i);
                continue;
            }
            self.exchange(i, out);
        }
        delivered
    }

    pub fn disconnect(&mut self, i: usize) {
        if let Some(sid) = self.links[i].take() {
            self.server.disconnect(sid);
        }
        self.boats[i].disconnect();
    }

    /// Let boat `i` and the server talk until neither has anything more to say.
    pub fn pump(&mut self, i: usize) {
        self.exchange(i, Vec::new());
    }

    /// As `pump`, with the boat told not to wait for a fuller frame: everything it has sealed goes.
    pub fn send_now(&mut self, i: usize) {
        self.boats[i].send_now();
        self.pump(i);
    }

    pub fn pump_all(&mut self) {
        for i in 0..self.boats.len() {
            self.pump(i);
        }
    }

    /// The server finishes a backup and tells connected boats.
    pub fn backup(&mut self) {
        for (sid, ack) in self.server.advance_backup() {
            self.note_sent(std::slice::from_ref(&ack), false);
            if let Some(i) = self.links.iter().position(|link| *link == Some(sid)) {
                let out = self.boats[i].receive(over_the_wire(ack));
                self.exchange(i, out);
            }
        }
    }

    /// The server is restored from its last backup. Every connection drops.
    pub fn restore(&mut self) {
        self.server.restore_from_backup();
        for i in 0..self.boats.len() {
            self.links[i] = None;
            self.boats[i].disconnect();
        }
    }

    /// Bring everything to rest: seal what is open, then reconnect, upload and back up until
    /// nothing more can change.
    pub fn settle(&mut self) {
        for boat in &mut self.boats {
            boat.flush();
        }
        for _ in 0..4 {
            for i in 0..self.boats.len() {
                self.connect(i);
                self.send_now(i);
            }
            self.backup();
        }
    }

    /// As `pump`, but the link is cut as soon as the boat has taken a message from the server
    /// for which `cut` is true. Returns whether it was cut.
    pub fn pump_until(&mut self, i: usize, cut: impl FnMut(&Envelope) -> bool) -> bool {
        self.exchange_until(i, Vec::new(), cut)
    }

    fn exchange(&mut self, i: usize, first: Vec<Envelope>) {
        self.exchange_until(i, first, |_| false);
    }

    fn exchange_until(
        &mut self,
        i: usize,
        first: Vec<Envelope>,
        mut cut: impl FnMut(&Envelope) -> bool,
    ) -> bool {
        let mut to_server: VecDeque<Envelope> = first.into();
        loop {
            if !self.boats[i].connected() {
                if let Some(sid) = self.links[i].take() {
                    self.server.disconnect(sid);
                }
                return false;
            }
            let Some(sid) = self.links[i] else {
                return false;
            };
            let Some(msg) = to_server.pop_front() else {
                let more = self.boats[i].poll();
                if more.is_empty() {
                    return false;
                }
                to_server.extend(more);
                continue;
            };
            let reply = self.server.on_message(sid, over_the_wire(msg));
            self.note_sent(&reply.out, reply.close);
            for answer in reply.out {
                let stop = cut(&answer);
                to_server.extend(self.boats[i].receive(over_the_wire(answer)));
                if stop {
                    self.disconnect(i);
                    return true;
                }
            }
            if reply.close {
                self.server.disconnect(sid);
                self.links[i] = None;
                self.boats[i].disconnect();
                return false;
            }
        }
    }
}
