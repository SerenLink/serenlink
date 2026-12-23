//! A `Store` in memory, for tests and the hunt. It keeps what a database would, in the shape
//! the store contract describes, and opens a stored frame once, when it commits.
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use sl_proto::artifact::ArtifactKind;
use sl_proto::ids::Class;
use sl_proto::v2::block::Block;
use sl_proto::v2::frame::{ChainHash, block_hash, open};
use sl_proto::v2::manifest::{MAX_MANIFEST_BYTES, Manifest};
use sl_proto::v2::signed;
use sl_proto::wire::DeviceState;

use crate::store::{
    Archived, ArtifactReport, ClassRecord, CommitKind, CommitRequest, CommitResult, DeviceRecord,
    Fleet, FrameRow, FrameStatus, Outcome, Published, Registration, Store, StoreError, TestStore,
};
use crate::types::{DeviceKey, Epoch, Lsn, StoredBlock};

#[derive(Clone, Default)]
struct ClassRows {
    /// Marks under the device's newest epoch, retired or not.
    cursor: ClassRecord,
    /// Frame rows, one per frame per epoch: the stored ones, and the quarantined ones that
    /// have not been released.
    rows: Vec<FrameRow>,
    /// Distinct stored blocks, in the order they first committed.
    stored: Vec<StoredBlock>,
    seen: HashSet<(u64, ChainHash)>,
}

fn is_quarantined(row: &FrameRow) -> bool {
    matches!(row.status, FrameStatus::Quarantined(_))
}

impl ClassRows {
    fn quarantined(&self) -> impl Iterator<Item = &FrameRow> {
        self.rows.iter().filter(|row| is_quarantined(row))
    }
}

#[derive(Clone)]
struct DeviceRow {
    public_key: [u8; 32],
    hardware_id: String,
    certificate: Vec<u8>,
    state: DeviceState,
    epoch: Option<Epoch>,
    retired: bool,
    issued_ms: Vec<u64>,
    /// Every epoch the device has ever held; an id is never issued twice.
    held: Vec<Epoch>,
    classes: [ClassRows; 3],
}

impl DeviceRow {
    fn new(reg: Registration) -> Self {
        Self {
            public_key: reg.public_key,
            hardware_id: reg.hardware_id,
            certificate: reg.certificate,
            state: reg.state,
            epoch: None,
            retired: false,
            issued_ms: Vec::new(),
            held: Vec::new(),
            classes: Default::default(),
        }
    }

    /// Apply a request already admitted.
    fn apply(&mut self, kind: &CommitKind, lsn: Lsn) {
        match kind {
            CommitKind::Frame { epoch, row, .. } => {
                let class = &mut self.classes[row.class.index()];
                class.cursor = ClassRecord {
                    committed_next: row.end_seq,
                    backed_up_next: class.cursor.backed_up_next,
                    chain: Some(row.chain_after),
                    commit_lsn: lsn,
                };
                class.rows.push(row.clone());
                if row.status == FrameStatus::Stored
                    && let Ok(frame) = open(&row.frame, &self.public_key)
                {
                    for sealed in frame.blocks {
                        let hash = block_hash(&sealed.encoded);
                        let key = (sealed.first_seq, hash);
                        if !class.seen.contains(&key)
                            && let Ok(block) = Block::decode_bounded(&sealed.encoded, sealed.count)
                        {
                            class.seen.insert(key);
                            class.stored.push(StoredBlock {
                                epoch: *epoch,
                                first_seq: sealed.first_seq,
                                hash,
                                block,
                            });
                        }
                    }
                }
            }
            CommitKind::NewEpoch {
                epoch,
                issued_at_ms,
                ..
            } => {
                self.epoch = Some(*epoch);
                self.retired = false;
                self.issued_ms.push(*issued_at_ms);
                self.held.push(*epoch);
                for class in &mut self.classes {
                    class.cursor = ClassRecord::default();
                }
            }
            CommitKind::RetireEpoch { .. } => {
                self.epoch = None;
                self.retired = true;
            }
            CommitKind::SetState { state, .. } => self.state = *state,
        }
    }
}

/// What a group's requests for one device would find, as each before it applies.
struct View {
    state: DeviceState,
    epoch: Option<Epoch>,
    committed: [u64; 3],
    held: Vec<Epoch>,
}

impl View {
    fn of(row: &DeviceRow) -> Self {
        Self {
            state: row.state,
            epoch: row.epoch,
            committed: row.classes.each_ref().map(|c| c.cursor.committed_next),
            held: row.held.clone(),
        }
    }

    fn admits(&mut self, kind: &CommitKind) -> bool {
        match kind {
            CommitKind::Frame {
                epoch,
                from_next,
                row,
            } => {
                let i = row.class.index();
                let fits = self.epoch == Some(*epoch) && self.committed[i] == *from_next;
                if fits {
                    self.committed[i] = row.end_seq;
                }
                fits
            }
            CommitKind::NewEpoch {
                replaces, epoch, ..
            } => {
                let fits = self.epoch == *replaces && !self.held.contains(epoch);
                if fits {
                    self.held.push(*epoch);
                    self.epoch = Some(*epoch);
                    self.committed = [0; 3];
                }
                fits
            }
            CommitKind::RetireEpoch { epoch } => {
                let fits = self.epoch == Some(*epoch);
                if fits {
                    self.epoch = None;
                }
                fits
            }
            CommitKind::SetState { from, state } => {
                let fits = self.state == *from;
                if fits {
                    self.state = *state;
                }
                fits
            }
        }
    }
}

#[derive(Default)]
pub struct MemStore {
    live: BTreeMap<DeviceKey, DeviceRow>,
    backup: BTreeMap<DeviceKey, DeviceRow>,
    lsn: u64,
    /// Every committed frame, in commit order, as a decoder reads it. Kept when a
    /// device registers again.
    archive: Vec<Archived>,
    /// The last number handed out. Snapshot and restore never touch it: numbers only grow.
    last_frame_no: u64,
    backup_archive: Vec<Archived>,
    /// Published bodies with their manifests, by artifact id (the index here).
    /// One body may be published more than once. Like the registry, these and the fleet, pins
    /// and reports below are outside the snapshot: a restore keeps them.
    artifacts: Vec<(Published, Vec<u8>)>,
    fleet: BTreeMap<(ArtifactKind, String), usize>,
    /// Pins, by device and kind. Kept when a device registers again.
    device_artifacts: BTreeMap<(DeviceKey, ArtifactKind), usize>,
    reports: BTreeMap<(DeviceKey, ArtifactKind), ArtifactReport>,
}

impl MemStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// The published `version` of `kind` for `hardware_id`.
    fn published(
        &self,
        kind: ArtifactKind,
        hardware_id: &str,
        version: u32,
    ) -> Result<usize, StoreError> {
        self.artifacts
            .iter()
            .position(|(p, _)| {
                let m = &p.manifest;
                (m.kind, m.hardware_id.as_str(), m.version) == (kind, hardware_id, version)
            })
            .ok_or_else(|| {
                StoreError(format!(
                    "{kind:?} version {version} is not published for {hardware_id}"
                ))
            })
    }
}

impl Store for MemStore {
    fn register(&mut self, device: DeviceKey, reg: Registration) -> Result<(), StoreError> {
        let row = DeviceRow::new(reg);
        self.live.insert(device, row.clone());
        self.backup.insert(device, row);
        Ok(())
    }

    fn set_state(&mut self, device: &DeviceKey, state: DeviceState) -> Result<(), StoreError> {
        for map in [&mut self.live, &mut self.backup] {
            if let Some(row) = map.get_mut(device) {
                row.state = state;
            }
        }
        Ok(())
    }

    fn load_device(
        &mut self,
        device: &DeviceKey,
        epochs_since_ms: u64,
    ) -> Result<Option<DeviceRecord>, StoreError> {
        Ok(self.live.get(device).map(|row| DeviceRecord {
            public_key: row.public_key,
            hardware_id: row.hardware_id.clone(),
            certificate: row.certificate.clone(),
            state: row.state,
            epoch: row.epoch,
            retired: row.retired,
            classes: row.classes.each_ref().map(|c| c.cursor),
            quarantined_bytes: row
                .classes
                .each_ref()
                .map(|c| c.quarantined().map(|r| r.frame.len() as u64).sum()),
            epochs_issued_ms: row
                .issued_ms
                .iter()
                .copied()
                .filter(|t| *t >= epochs_since_ms)
                .collect(),
            artifacts: self
                .device_artifacts
                .range((*device, ArtifactKind::Configuration)..=(*device, ArtifactKind::Trust))
                .filter_map(|((_, kind), id)| {
                    self.artifacts.get(*id).map(|(p, _)| (*kind, p.clone()))
                })
                .collect(),
        }))
    }

    fn commit(&mut self, group: &[CommitRequest]) -> Result<Vec<CommitResult>, StoreError> {
        let mut views: BTreeMap<DeviceKey, View> = BTreeMap::new();
        let mut stale: BTreeSet<DeviceKey> = BTreeSet::new();
        for request in group {
            if stale.contains(&request.device) {
                continue;
            }
            let Some(row) = self.live.get(&request.device) else {
                stale.insert(request.device);
                continue;
            };
            let view = views.entry(request.device).or_insert_with(|| View::of(row));
            if !view.admits(&request.kind) {
                stale.insert(request.device);
            }
        }
        let lsn = Lsn(self.lsn + 1);
        let mut applied = false;
        for request in group.iter().filter(|r| !stale.contains(&r.device)) {
            if let Some(row) = self.live.get_mut(&request.device) {
                row.apply(&request.kind, lsn);
                applied = true;
                if let CommitKind::Frame {
                    epoch, row: frame, ..
                } = &request.kind
                {
                    self.last_frame_no += 1;
                    let frame_no = self.last_frame_no;
                    self.archive.push(Archived {
                        frame_no,
                        device: request.device,
                        epoch: *epoch,
                        row: frame.clone(),
                    });
                }
            }
        }
        if applied {
            self.lsn = lsn.0;
        }
        Ok(group
            .iter()
            .map(|r| CommitResult {
                id: r.id,
                outcome: if stale.contains(&r.device) {
                    Outcome::Stale
                } else {
                    Outcome::Committed { lsn }
                },
            })
            .collect())
    }

    fn record_backup(
        &mut self,
        device: &DeviceKey,
        epoch: &Epoch,
        backed_up_next: [u64; 3],
    ) -> Result<(), StoreError> {
        if let Some(row) = self.live.get_mut(device)
            && row.epoch == Some(*epoch)
        {
            for (class, next) in row.classes.iter_mut().zip(backed_up_next) {
                let cursor = &mut class.cursor;
                cursor.backed_up_next = cursor.backed_up_next.max(next.min(cursor.committed_next));
            }
        }
        Ok(())
    }

    fn read_chunk(
        &mut self,
        sha256: &[u8; 32],
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, StoreError> {
        if len == 0 {
            return Err(StoreError("a chunk of no bytes".into()));
        }
        // Bodies with one sha256 are identical, so any will do.
        let (_, body) = self
            .artifacts
            .iter()
            .find(|(p, _)| p.manifest.sha256 == *sha256)
            .ok_or_else(|| StoreError("no artifact with that sha256 is published".into()))?;
        let start = usize::try_from(offset)
            .ok()
            .filter(|s| *s < body.len())
            .ok_or_else(|| StoreError(format!("offset {offset} is at or past the body's end")))?;
        let end = start.saturating_add(len as usize).min(body.len());
        Ok(body[start..end].to_vec())
    }

    fn record_report(&mut self, report: &ArtifactReport) -> Result<(), StoreError> {
        if !self.live.contains_key(&report.device) {
            return Err(StoreError("a report from a device never registered".into()));
        }
        self.reports
            .insert((report.device, report.kind), report.clone());
        Ok(())
    }

    fn fleet(&mut self) -> Result<Fleet, StoreError> {
        Ok(self
            .fleet
            .iter()
            .filter_map(|(key, id)| {
                self.artifacts
                    .get(*id)
                    .map(|(p, _)| (key.clone(), p.clone()))
            })
            .collect())
    }
}

impl TestStore for MemStore {
    fn snapshot(&mut self) {
        self.backup = self.live.clone();
        self.backup_archive = self.archive.clone();
    }

    fn restore(&mut self) {
        self.live = self.backup.clone();
        self.archive = self.backup_archive.clone();
    }

    fn current_lsn(&self) -> Lsn {
        Lsn(self.lsn)
    }

    fn stored(&self, device: &DeviceKey, class: Class) -> Cow<'_, [StoredBlock]> {
        match self.live.get(device) {
            Some(row) => Cow::Borrowed(row.classes[class.index()].stored.as_slice()),
            None => Cow::Borrowed(&[]),
        }
    }

    fn quarantined(&self, device: &DeviceKey, class: Class) -> usize {
        self.live
            .get(device)
            .map_or(0, |row| row.classes[class.index()].quarantined().count())
    }

    fn committed_next(&self, device: &DeviceKey, class: Class) -> u64 {
        self.live
            .get(device)
            .map_or(0, |row| row.classes[class.index()].cursor.committed_next)
    }

    fn epoch(&self, device: &DeviceKey) -> Option<Epoch> {
        self.live.get(device).and_then(|row| row.epoch)
    }

    fn frames(&self, device: &DeviceKey, class: Class) -> Vec<FrameRow> {
        self.live
            .get(device)
            .map_or_else(Vec::new, |row| row.classes[class.index()].rows.clone())
    }

    fn release_quarantined(&mut self, device: &DeviceKey, class: Class) {
        if let Some(row) = self.live.get_mut(device) {
            row.classes[class.index()]
                .rows
                .retain(|row| !is_quarantined(row));
        }
    }

    fn archive_since(&self, after: u64) -> Vec<Archived> {
        self.archive
            .iter()
            .filter(|a| a.frame_no > after)
            .cloned()
            .collect()
    }

    fn publish(&mut self, signed: &[u8], body: &[u8]) -> Result<(), StoreError> {
        let m =
            signed::payload_unverified(signed, signed::Kind::ReleaseManifest, MAX_MANIFEST_BYTES)
                .and_then(|payload| Manifest::from_payload(&payload))
                .map_err(|e| StoreError(format!("the manifest cannot be read: {e:?}")))?;
        if m.version == 0 {
            return Err(StoreError("version 0 is never published".into()));
        }
        if !m.body_matches(body) {
            return Err(StoreError(
                "the body is not the one the manifest describes".into(),
            ));
        }
        if self.published(m.kind, &m.hardware_id, m.version).is_ok() {
            return Err(StoreError(format!(
                "{:?} version {} is already published for {}",
                m.kind, m.version, m.hardware_id
            )));
        }
        let published = Published {
            manifest: m,
            signed: signed.to_vec(),
        };
        self.artifacts.push((published, body.to_vec()));
        Ok(())
    }

    fn set_fleet(
        &mut self,
        kind: ArtifactKind,
        hardware_id: &str,
        version: Option<u32>,
    ) -> Result<(), StoreError> {
        let key = (kind, hardware_id.to_string());
        match version {
            None => {
                self.fleet.remove(&key);
            }
            Some(v) => {
                let id = self.published(kind, hardware_id, v)?;
                self.fleet.insert(key, id);
            }
        }
        Ok(())
    }

    fn set_device_artifact(
        &mut self,
        device: &DeviceKey,
        kind: ArtifactKind,
        version: Option<u32>,
    ) -> Result<(), StoreError> {
        let row = self
            .live
            .get(device)
            .ok_or_else(|| StoreError("a device never registered".into()))?;
        match version {
            None => {
                self.device_artifacts.remove(&(*device, kind));
            }
            Some(v) => {
                let id = self.published(kind, &row.hardware_id, v)?;
                self.device_artifacts.insert((*device, kind), id);
            }
        }
        Ok(())
    }

    fn reports(&self, device: &DeviceKey) -> Vec<ArtifactReport> {
        self.reports
            .range((*device, ArtifactKind::Configuration)..=(*device, ArtifactKind::Trust))
            .map(|(_, r)| r.clone())
            .collect()
    }
}
