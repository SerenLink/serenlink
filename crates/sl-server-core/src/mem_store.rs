//! A `Store` in memory, for tests and the hunt. It keeps what a database would, in the shape
//! the store contract describes, and decodes a stored block once, when it commits.
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use sl_proto::artifact::{ArtifactKind, Manifest, body_matches};
use sl_proto::ids::Class;
use sl_proto::wire::DeviceState;

use crate::check::{Body, read_body};
use crate::store::{
    Archived, ArtifactReport, ArtifactSet, BatchStatus, ClassRecord, CommitKind, CommitRequest,
    CommitResult, DeviceRecord, Outcome, Store, StoreError, TestStore,
};
use crate::types::{DeviceKey, Epoch, Lsn, StoredBlock};

#[derive(Clone, Default)]
struct ClassRows {
    /// Marks under the device's newest epoch, retired or not.
    cursor: ClassRecord,
    /// Batch rows: one per batch per epoch.
    rows: usize,
    /// Distinct stored blocks, in the order they first committed.
    stored: Vec<StoredBlock>,
    seen: HashSet<[u8; 16]>,
    quarantined: usize,
    quarantined_bytes: u64,
}

#[derive(Clone)]
struct DeviceRow {
    public_key: [u8; 32],
    state: DeviceState,
    epoch: Option<Epoch>,
    retired: bool,
    issued_ms: Vec<u64>,
    /// Every epoch the device has ever held; an id is never issued twice.
    held: Vec<Epoch>,
    classes: [ClassRows; 3],
}

impl DeviceRow {
    fn new(public_key: [u8; 32], state: DeviceState) -> Self {
        Self {
            public_key,
            state,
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
            CommitKind::Batch { epoch, row, .. } => {
                let class = &mut self.classes[row.class.index()];
                class.cursor = ClassRecord {
                    committed_next: row.end_seq,
                    backed_up_next: class.cursor.backed_up_next,
                    last: Some((row.first_seq, row.hash)),
                    chain: Some(row.chain),
                    commit_lsn: lsn,
                };
                class.rows += 1;
                match (row.status, &row.block) {
                    (BatchStatus::Stored, Some(bytes)) => {
                        let count = (row.end_seq - row.first_seq) as u32;
                        if !class.seen.contains(&row.hash)
                            && let Body::Block(block) = read_body(
                                row.format_version,
                                row.compression,
                                bytes,
                                &row.hash,
                                count,
                            )
                        {
                            class.seen.insert(row.hash);
                            class.stored.push(StoredBlock {
                                epoch: *epoch,
                                first_seq: row.first_seq,
                                hash: row.hash,
                                block: *block,
                            });
                        }
                    }
                    (BatchStatus::Quarantined, Some(bytes)) => {
                        class.quarantined += 1;
                        class.quarantined_bytes += bytes.len() as u64;
                    }
                    _ => {}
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
            CommitKind::Batch {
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
    /// Every committed batch, in commit order, as a decoder reads it. Kept when a
    /// device registers again.
    archive: Vec<Archived>,
    /// The last number handed out. Snapshot and restore never touch it: numbers only grow.
    last_batch_no: u64,
    backup_archive: Vec<Archived>,
    /// Published bodies with their manifests, by artifact id (the index here).
    /// One body may be published more than once. Like the registry, these and the fleet, pins
    /// and reports below are outside the snapshot: a restore keeps them.
    artifacts: Vec<(Manifest, Vec<u8>)>,
    fleet: BTreeMap<ArtifactKind, usize>,
    /// Pins (release kinds) and configuration, by device and kind. Kept when a device
    /// registers again.
    device_artifacts: BTreeMap<(DeviceKey, ArtifactKind), usize>,
    reports: BTreeMap<(DeviceKey, ArtifactKind), ArtifactReport>,
}

impl MemStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// The published `version` of `kind`: a release, or `device`'s configuration.
    fn published(&self, device: &DeviceKey, kind: ArtifactKind, version: u32) -> Option<usize> {
        self.artifacts.iter().position(|(m, _)| {
            m.kind() == Some(kind)
                && m.version == version
                && (kind.is_release() || m.device_id.as_slice() == device.as_slice())
        })
    }
}

impl Store for MemStore {
    fn register(
        &mut self,
        device: DeviceKey,
        public_key: [u8; 32],
        state: DeviceState,
    ) -> Result<(), StoreError> {
        let row = DeviceRow::new(public_key, state);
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
            state: row.state,
            epoch: row.epoch,
            retired: row.retired,
            classes: row.classes.each_ref().map(|c| c.cursor),
            quarantined_bytes: row.classes.each_ref().map(|c| c.quarantined_bytes),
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
                    self.artifacts.get(*id).map(|(m, _)| (*kind, m.clone()))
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
                if let CommitKind::Batch {
                    epoch, row: batch, ..
                } = &request.kind
                {
                    self.last_batch_no += 1;
                    let batch_no = self.last_batch_no;
                    self.archive.push(Archived {
                        batch_no,
                        device: request.device,
                        epoch: *epoch,
                        row: batch.clone(),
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
            .find(|(m, _)| m.sha256.as_slice() == sha256.as_slice())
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

    fn fleet(&mut self) -> Result<ArtifactSet, StoreError> {
        Ok(self
            .fleet
            .iter()
            .filter_map(|(kind, id)| self.artifacts.get(*id).map(|(m, _)| (*kind, m.clone())))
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
            .map_or(0, |row| row.classes[class.index()].quarantined)
    }

    fn committed_next(&self, device: &DeviceKey, class: Class) -> u64 {
        self.live
            .get(device)
            .map_or(0, |row| row.classes[class.index()].cursor.committed_next)
    }

    fn epoch(&self, device: &DeviceKey) -> Option<Epoch> {
        self.live.get(device).and_then(|row| row.epoch)
    }

    fn batch_rows(&self, device: &DeviceKey, class: Class) -> usize {
        self.live
            .get(device)
            .map_or(0, |row| row.classes[class.index()].rows)
    }

    fn archive_since(&self, after: u64) -> Vec<Archived> {
        self.archive
            .iter()
            .filter(|a| a.batch_no > after)
            .cloned()
            .collect()
    }

    fn publish(&mut self, manifest: &Manifest, body: &[u8]) -> Result<(), StoreError> {
        let kind = manifest
            .kind()
            .ok_or_else(|| StoreError(format!("no artifact kind {}", manifest.kind)))?;
        if manifest.sha().is_none() {
            return Err(StoreError("the manifest's sha256 is not 32 bytes".into()));
        }
        if manifest.version == 0 {
            return Err(StoreError("version 0 is never published".into()));
        }
        if body.is_empty() || !body_matches(manifest, body) {
            return Err(StoreError(
                "the body is not the one the manifest describes".into(),
            ));
        }
        let device: DeviceKey = if kind.is_release() {
            if !manifest.device_id.is_empty() {
                return Err(StoreError("a release kind names no device".into()));
            }
            [0; 16]
        } else {
            let device: DeviceKey = manifest
                .device_id
                .as_slice()
                .try_into()
                .map_err(|_| StoreError("a configuration names one device".into()))?;
            if !self.live.contains_key(&device) {
                return Err(StoreError(
                    "a configuration for a device never registered".into(),
                ));
            }
            device
        };
        if self.published(&device, kind, manifest.version).is_some() {
            return Err(StoreError(format!(
                "{kind:?} version {} is already published",
                manifest.version
            )));
        }
        self.artifacts.push((manifest.clone(), body.to_vec()));
        Ok(())
    }

    fn set_fleet(&mut self, kind: ArtifactKind, version: Option<u32>) -> Result<(), StoreError> {
        if !kind.is_release() {
            return Err(StoreError(format!("{kind:?} has no fleet default")));
        }
        match version {
            None => {
                self.fleet.remove(&kind);
            }
            Some(v) => {
                let id = self
                    .published(&[0; 16], kind, v)
                    .ok_or_else(|| StoreError(format!("{kind:?} version {v} is not published")))?;
                self.fleet.insert(kind, id);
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
        if !self.live.contains_key(device) {
            return Err(StoreError("a device never registered".into()));
        }
        match version {
            None => {
                self.device_artifacts.remove(&(*device, kind));
            }
            Some(v) => {
                let id = self
                    .published(device, kind, v)
                    .ok_or_else(|| StoreError(format!("{kind:?} version {v} is not published")))?;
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
