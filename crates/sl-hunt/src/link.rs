//! One device's connection to the server: two queues of encoded messages that move only
//! when the driver moves them, so every interleaving is reachable.
use std::collections::VecDeque;

use sl_proto::v2::manifest::Manifest;
use sl_proto::wire::Offer;
use sl_sim::refserver::SessionId;

use crate::op::Dir;

/// Messages kept per direction for `Replay`.
const HISTORY: usize = 256;

#[derive(Default)]
pub struct Link {
    /// The server's session for this connection, while one is open.
    pub sid: Option<SessionId>,
    pub up: VecDeque<Vec<u8>>,
    pub down: VecDeque<Vec<u8>>,
    /// The server closed the session; the device learns once the down queue is drained.
    pub server_closed: bool,
    /// This connection is an impostor's (`Relay`, `ForgedServer`): the device must never get
    /// past `AwaitChallenge` on it.
    pub impostor: bool,
    /// Server time anchors the device took while its connection was an impostor's, over the
    /// whole run: `reset` keeps it. Anything but 0 is `ImpostorAccepted`.
    pub impostor_anchors: u64,
    /// The last Offer the server sent this connection.
    pub offer: Option<Offer>,
    /// What a byzantine server forged on this connection, with the body it serves if asked.
    pub forged: Vec<(Manifest, Vec<u8>)>,
    /// What the device ran when it sent this connection's Hello, by `ArtifactKind::index`.
    pub hello_running: [u32; 4],
    history_up: VecDeque<Vec<u8>>,
    history_down: VecDeque<Vec<u8>>,
}

impl Link {
    pub fn is_open(&self) -> bool {
        self.sid.is_some()
    }

    /// Forget the connection and everything in flight. History survives, for `Replay`.
    pub fn reset(&mut self) {
        self.sid = None;
        self.up.clear();
        self.down.clear();
        self.server_closed = false;
        self.impostor = false;
        self.offer = None;
        self.forged.clear();
    }

    fn parts(&mut self, dir: Dir) -> (&mut VecDeque<Vec<u8>>, &mut VecDeque<Vec<u8>>) {
        match dir {
            Dir::Up => (&mut self.up, &mut self.history_up),
            Dir::Down => (&mut self.down, &mut self.history_down),
        }
    }

    /// Queue a message for delivery and remember it.
    pub fn send(&mut self, dir: Dir, bytes: Vec<u8>) {
        let (queue, history) = self.parts(dir);
        if history.len() == HISTORY {
            history.pop_front();
        }
        history.push_back(bytes.clone());
        queue.push_back(bytes);
    }

    pub fn duplicate(&mut self, dir: Dir) {
        let (queue, _) = self.parts(dir);
        if let Some(front) = queue.front().cloned() {
            queue.push_front(front);
        }
    }

    pub fn reorder(&mut self, dir: Dir) {
        let (queue, _) = self.parts(dir);
        if queue.len() >= 2 {
            queue.swap(0, 1);
        }
    }

    pub fn bit_flip(&mut self, dir: Dir, at: u32) {
        let (queue, _) = self.parts(dir);
        if let Some(front) = queue.front_mut()
            && !front.is_empty()
        {
            let i = at as usize % front.len();
            front[i] ^= 1 << (at % 8);
        }
    }

    pub fn replay(&mut self, dir: Dir, pick: u32) {
        let (queue, history) = self.parts(dir);
        if !history.is_empty() {
            let msg = history[pick as usize % history.len()].clone();
            queue.push_back(msg);
        }
    }
}
