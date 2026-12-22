//! The v2 trust store (spec 1.5): release keys and log keys with roles and per-role
//! thresholds, freshness, certificate revocation, the oldest protocol version given full
//! service, and the appliance's TLS root.
//!
//! A successor is accepted only if the current store's keys sign it to the current trust
//! threshold **and** its own keys sign it to its own trust threshold, as TUF requires of a
//! new root: the first proves authority, the second that the new keys are really held. A
//! verifier outside SerenLink starts from a pinned root, the SHA-256 of the first store it
//! trusts, published out of band (`open_pinned`); a store that only signs itself proves
//! nothing.
//!
//! A store has one encoding: `from_payload(b)?.to_payload() == b` for every accepted `b`
//! without extension keys (1000 and up, which a decoder ignores). So an explicit `valid_from`
//! of 0, an empty floor, a device floor step at serial 0, an identity floor whose first step
//! is not above `min_identity_serial` or is from 0, floor steps not strictly ascending in both
//! serial and `from_ms`, revocation lists not strictly ascending by serial, and a listed
//! revocation that the identity floor (its minimum included) or the device floor already makes are
//! `NonCanonical`. Only a log key carries a validity window, since windows bind only log-key
//! checkpoints: on another key one would look binding and not be.
//!
//! The device floor is a list of steps `(serial, from_ms)`: a device serial `s` is revoked
//! from `floor_from(s)`, the `from_ms` of the first step whose serial is above `s`, and not by
//! the floor at all above the last step. Since the steps rise in both, `floor_from` never falls
//! as `s` rises. It revokes from a time, as a listed revocation does, so data registered before
//! it keeps its standing (ADR 0013, ADR 0017).
//!
//! The identity floor is the same list for identity serials, `[[min_identity_serial, 0]] ++
//! identity_floor`: the minimum is its step at time 0, which revokes whatever the time, and
//! `identity_floor` (key 11) holds the timed steps above it. Its time is compared with the
//! receipted registration time of the device certificate the identity signed, so certificates
//! registered before keep their standing, and so do their devices' later frames (ADR 0018).
//! A listed identity revocation takes effect from its `from_ms`, compared with the same
//! registration time (ADR 0023).
//!
//! Revocation only grows from a store to its successor (`accept_successor`): every serial the
//! current identity floor (its minimum included) or device floor revokes, the successor's
//! revokes from the same time or earlier, so `min_identity_serial` never falls; and a listed
//! revocation, of an identity or a device, is never moved later nor dropped unless the
//! successor's floor of its kind covers it.
//! Raising the minimum, or adding floor steps, is how a store makes room in its capped lists.
//! Since a floor's time never falls as the serial rises, the check need only look at the top
//! serial of each current step's range.
use alloc::vec;
use alloc::vec::Vec;

use coset::cbor::value::Value;
use sha2::{Digest, Sha256};

use super::cbor::{self, Map, bytes, map, uint};
use super::refusal::Refusal;
use super::release::{ReleaseKey, ReleaseSecret, Roles};
use super::signed::{self, Kind};

/// Three hybrid signatures (about 8 KB each) and a full payload fit.
pub const MAX_TRUST_STORE_BYTES: usize = 34 * 1024;
/// Release keys and log keys together.
pub const MAX_RELEASE_KEYS: usize = 6;
pub const MAX_REVOKED_IDENTITIES: usize = 64;
pub const MAX_REVOKED_DEVICES: usize = 256;
/// Steps of the device floor. One step a year compacts revocations for 32 years before two
/// steps must merge; a full floor is about 600 bytes of the store's 34 KiB.
pub const MAX_FLOOR_STEPS: usize = 32;
/// Steps of the identity floor, above `min_identity_serial`.
pub const MAX_IDENTITY_FLOOR_STEPS: usize = 32;
pub const MAX_TLS_ROOT_BYTES: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Thresholds {
    pub trust: u8,
    pub firmware: u8,
    pub tables: u8,
    pub config: u8,
    pub identity: u8,
}

impl Thresholds {
    pub const ONE: Thresholds = Thresholds {
        trust: 1,
        firmware: 1,
        tables: 1,
        config: 1,
        identity: 1,
    };

    /// The threshold for `role`; a role this store does not know cannot be met.
    pub fn for_role(&self, role: Roles) -> usize {
        usize::from(match role {
            Roles::TRUST => self.trust,
            Roles::FIRMWARE => self.firmware,
            Roles::TABLES => self.tables,
            Roles::CONFIG => self.config,
            Roles::IDENTITY => self.identity,
            _ => u8::MAX,
        })
    }
}

/// A revoked identity certificate. Device certificates it signed that were registered before
/// `from_ms` keep their standing, and so do their devices' later frames; later ones are
/// refused. Without a proven registration time every revocation applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityRevocation {
    pub serial: u64,
    pub from_ms: u64,
}

/// A revoked device certificate. Frames registered before `from_ms` keep their standing;
/// later ones are refused. Without a proven registration time every revocation applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceRevocation {
    pub serial: u64,
    pub from_ms: u64,
}

/// One step of the device floor: every device certificate below `serial` and at or above the
/// previous step's serial is revoked from `from_ms`, as if each were listed with that time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FloorStep {
    pub serial: u64,
    pub from_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustStore {
    pub version: u64,
    pub fresh_until_ms: u64,
    pub release_keys: Vec<ReleaseKey>,
    pub thresholds: Thresholds,
    /// Server identity certificates (signed by release keys) below this serial are revoked,
    /// whatever the registration time: the identity floor's step at time 0.
    pub min_identity_serial: u64,
    /// The identity floor's timed steps above `min_identity_serial`, read with it as
    /// `[[min_identity_serial, 0]] ++ identity_floor` under the device floor's rules: the first
    /// serial above the minimum and the first `from_ms` at least 1. No steps (empty) is
    /// written by leaving the field out.
    pub identity_floor: Vec<FloorStep>,
    /// Strictly ascending by serial, none that the identity floor already revokes from the same
    /// time or earlier.
    pub revoked_identity_serials: Vec<IdentityRevocation>,
    pub min_full_version: u32,
    pub appliance_tls_root: Option<Vec<u8>>,
    /// Device certificates (signed by the identity key) have their own serial space. Steps
    /// strictly ascending in serial and in `from_ms`, the first serial at least 1; no floor
    /// (empty) is written by leaving the field out.
    pub device_floor: Vec<FloorStep>,
    pub revoked_devices: Vec<DeviceRevocation>,
}

const KEY_FIELDS: &[u64] = &[1, 2, 3, 4, 5];

impl TrustStore {
    /// The payload as the fields stand, unchecked: `sign` checks it.
    pub fn to_payload(&self) -> Vec<u8> {
        let keys = self
            .release_keys
            .iter()
            .map(|k| {
                let mut fields = vec![
                    (1, bytes(&k.ed25519)),
                    (2, bytes(&k.slh_dsa)),
                    (3, uint(k.roles.0.into())),
                ];
                if k.valid_from_ms != 0 {
                    fields.push((4, uint(k.valid_from_ms)));
                }
                if let Some(until) = k.valid_until_ms {
                    fields.push((5, uint(until)));
                }
                map(fields)
            })
            .collect();
        let t = &self.thresholds;
        let thresholds = map(vec![
            (1, uint(t.trust.into())),
            (2, uint(t.firmware.into())),
            (3, uint(t.tables.into())),
            (4, uint(t.config.into())),
            (5, uint(t.identity.into())),
        ]);
        let mut fields = vec![
            (1, uint(self.version)),
            (2, uint(self.fresh_until_ms)),
            (3, Value::Array(keys)),
            (4, thresholds),
            (5, uint(self.min_identity_serial)),
            (
                6,
                Value::Array(
                    self.revoked_identity_serials
                        .iter()
                        .map(|r| Value::Array(vec![uint(r.serial), uint(r.from_ms)]))
                        .collect(),
                ),
            ),
            (7, uint(self.min_full_version.into())),
        ];
        if let Some(root) = &self.appliance_tls_root {
            fields.push((8, bytes(root)));
        }
        fields.push((
            9,
            Value::Array(
                self.revoked_devices
                    .iter()
                    .map(|r| Value::Array(vec![uint(r.serial), uint(r.from_ms)]))
                    .collect(),
            ),
        ));
        if !self.device_floor.is_empty() {
            let steps = self
                .device_floor
                .iter()
                .map(|f| Value::Array(vec![uint(f.serial), uint(f.from_ms)]));
            fields.push((10, Value::Array(steps.collect())));
        }
        if !self.identity_floor.is_empty() {
            let steps = self
                .identity_floor
                .iter()
                .map(|f| Value::Array(vec![uint(f.serial), uint(f.from_ms)]));
            fields.push((11, Value::Array(steps.collect())));
        }
        cbor::encode(&map(fields))
    }

    pub fn from_payload(payload: &[u8]) -> Result<TrustStore, Refusal> {
        let m = cbor::decode(
            payload,
            MAX_TRUST_STORE_BYTES,
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
        )?;
        let keys = m.array(3)?;
        if keys.is_empty() {
            return Err(Refusal::Malformed);
        }
        if keys.len() > MAX_RELEASE_KEYS {
            return Err(Refusal::TooLarge);
        }
        let mut release_keys: Vec<ReleaseKey> = Vec::with_capacity(keys.len());
        for k in keys {
            let k = Map::from_value(k.clone(), KEY_FIELDS)?;
            let roles = Roles(u8::try_from(k.u64(3)?).map_err(|_| Refusal::Malformed)?);
            let any = Roles(Roles::ALL.0 | Roles::LOG.0);
            if roles.0 == 0
                || !any.contains(roles)
                || (roles.contains(Roles::LOG) && roles != Roles::LOG)
            {
                return Err(Refusal::Malformed);
            }
            if (k.get(4).is_some() || k.get(5).is_some()) && roles != Roles::LOG {
                return Err(Refusal::Malformed);
            }
            let key = ReleaseKey {
                ed25519: cbor::fixed(k.bytes(1)?)?,
                slh_dsa: cbor::fixed(k.bytes(2)?)?,
                roles,
                // 0 is written by leaving the field out.
                valid_from_ms: match k.get(4).map(cbor::as_u64).transpose()? {
                    Some(0) => return Err(Refusal::NonCanonical),
                    Some(v) => v,
                    None => 0,
                },
                valid_until_ms: match k.get(5) {
                    Some(v) => Some(cbor::as_u64(v)?),
                    None => None,
                },
            };
            // A half shared between entries would let one key count twice.
            if release_keys
                .iter()
                .any(|o| o.ed25519 == key.ed25519 || o.slh_dsa == key.slh_dsa)
            {
                return Err(Refusal::Malformed);
            }
            if key
                .valid_until_ms
                .is_some_and(|until| until < key.valid_from_ms)
            {
                return Err(Refusal::Malformed);
            }
            release_keys.push(key);
        }
        let t = Map::from_value(m.req(4)?.clone(), &[1, 2, 3, 4, 5])?;
        let threshold = |key: u64, role: Roles| -> Result<u8, Refusal> {
            let v = t.u64(key)?;
            let holders = release_keys
                .iter()
                .filter(|k| k.roles.contains(role))
                .count() as u64;
            // Zero would accept anything; more than the role's keys could never be met again.
            if v == 0 || v > holders {
                return Err(Refusal::Malformed);
            }
            Ok(v as u8)
        };
        let thresholds = Thresholds {
            trust: threshold(1, Roles::TRUST)?,
            firmware: threshold(2, Roles::FIRMWARE)?,
            tables: threshold(3, Roles::TABLES)?,
            config: threshold(4, Roles::CONFIG)?,
            identity: threshold(5, Roles::IDENTITY)?,
        };
        let identities = m.array(6)?;
        if identities.len() > MAX_REVOKED_IDENTITIES {
            return Err(Refusal::TooLarge);
        }
        let revoked_identity_serials = identities
            .iter()
            .map(|r| serial_from(r).map(|(serial, from_ms)| IdentityRevocation { serial, from_ms }))
            .collect::<Result<Vec<_>, _>>()?;
        if !cbor::ascending(revoked_identity_serials.iter().map(|r| r.serial)) {
            return Err(Refusal::NonCanonical);
        }
        let min_identity_serial = m.u64(5)?;
        let appliance_tls_root = match m.get(8) {
            Some(v) => {
                let root = cbor::as_bytes(v)?;
                if root.is_empty() {
                    return Err(Refusal::Malformed);
                }
                if root.len() > MAX_TLS_ROOT_BYTES {
                    return Err(Refusal::TooLarge);
                }
                Some(root.to_vec())
            }
            None => None,
        };
        let devices = m.array(9)?;
        if devices.len() > MAX_REVOKED_DEVICES {
            return Err(Refusal::TooLarge);
        }
        let revoked_devices = devices
            .iter()
            .map(|r| serial_from(r).map(|(serial, from_ms)| DeviceRevocation { serial, from_ms }))
            .collect::<Result<Vec<_>, _>>()?;
        if !cbor::ascending(revoked_devices.iter().map(|r| r.serial)) {
            return Err(Refusal::NonCanonical);
        }
        let device_floor = floor_steps(m.get(10), MAX_FLOOR_STEPS)?;
        // A step at 0 revokes nothing: a second encoding of the floor without it.
        if device_floor.first().is_some_and(|f| f.serial == 0) || !rising(&device_floor) {
            return Err(Refusal::NonCanonical);
        }
        // The identity floor follows its step at time 0, the minimum: a first step at or below
        // the minimum revokes nothing more, and one from 0 is the minimum written another way.
        let identity_floor = floor_steps(m.get(11), MAX_IDENTITY_FLOOR_STEPS)?;
        if identity_floor
            .first()
            .is_some_and(|f| f.serial <= min_identity_serial || f.from_ms == 0)
            || !rising(&identity_floor)
        {
            return Err(Refusal::NonCanonical);
        }
        // Neither may a revocation that the floor of its kind already makes be listed; below the
        // minimum, the identity floor revokes from 0.
        if revoked_identity_serials.iter().any(|r| {
            r.serial < min_identity_serial
                || floor_from(&identity_floor, r.serial).is_some_and(|t| t <= r.from_ms)
        }) {
            return Err(Refusal::NonCanonical);
        }
        if revoked_devices
            .iter()
            .any(|r| floor_from(&device_floor, r.serial).is_some_and(|t| t <= r.from_ms))
        {
            return Err(Refusal::NonCanonical);
        }
        Ok(TrustStore {
            version: m.u64(1)?,
            fresh_until_ms: m.u64(2)?,
            release_keys,
            thresholds,
            min_identity_serial,
            identity_floor,
            revoked_identity_serials,
            min_full_version: u32::try_from(m.u64(7)?).map_err(|_| Refusal::Malformed)?,
            appliance_tls_root,
            device_floor,
            revoked_devices,
        })
    }

    /// It refuses what a reader would: whatever [`TrustStore::from_payload`] refuses, with its
    /// refusal, and as `TooLarge` a store over [`MAX_TRUST_STORE_BYTES`] once signed. No signer
    /// at all is `Malformed` (see [`signed::seal_multi`]). It does not check that the
    /// signers meet a trust threshold, this store's own or its predecessor's: readers do.
    pub fn sign(&self, signers: &[&ReleaseSecret]) -> Result<Vec<u8>, Refusal> {
        let payload = self.to_payload();
        Self::from_payload(&payload)?;
        let signed = signed::seal_multi(Kind::TrustStore, payload, signers)?;
        signed::capped(signed, MAX_TRUST_STORE_BYTES)
    }

    fn self_signed(signed_store: &[u8], store: &TrustStore) -> Result<(), Refusal> {
        signed::open_multi(
            signed_store,
            Kind::TrustStore,
            MAX_TRUST_STORE_BYTES,
            &store.release_keys,
            Roles::TRUST,
            store.threshold(Roles::TRUST),
        )
        .map(|_| ())
    }

    /// A store signed by its own keys to its own trust threshold. Trust it only as a device
    /// does, from its factory image; a verifier uses `open_pinned`.
    pub fn open_baseline(signed_store: &[u8]) -> Result<TrustStore, Refusal> {
        let payload =
            signed::payload_unverified(signed_store, Kind::TrustStore, MAX_TRUST_STORE_BYTES)?;
        let store = Self::from_payload(&payload)?;
        Self::self_signed(signed_store, &store)?;
        Ok(store)
    }

    /// The newest store of `chain`, whose first store must hash to `pin` and each later one
    /// be an accepted successor of the one before.
    pub fn open_pinned(chain: &[&[u8]], pin: &[u8; 32]) -> Result<TrustStore, Refusal> {
        let (first, rest) = chain.split_first().ok_or(Refusal::Malformed)?;
        if Sha256::digest(first).as_slice() != pin {
            return Err(Refusal::NotPinned);
        }
        let mut store = Self::open_baseline(first)?;
        for next in rest {
            store = store.accept_successor(next)?;
        }
        Ok(store)
    }

    pub fn accept_successor(&self, signed_store: &[u8]) -> Result<TrustStore, Refusal> {
        let payload = signed::open_multi(
            signed_store,
            Kind::TrustStore,
            MAX_TRUST_STORE_BYTES,
            &self.release_keys,
            Roles::TRUST,
            self.threshold(Roles::TRUST),
        )?;
        let next = Self::from_payload(&payload)?;
        if next.version <= self.version {
            return Err(Refusal::NotNewer);
        }
        if !self.revocation_grows_to(&next) {
            return Err(Refusal::Malformed);
        }
        Self::self_signed(signed_store, &next)?;
        Ok(next)
    }

    /// Whether `next` revokes everything this store revokes (spec 1.5). Both lists are
    /// strictly ascending by serial, as `from_payload` requires.
    fn revocation_grows_to(&self, next: &TrustStore) -> bool {
        // The identity floor's steps, the minimum's at time 0 first, checked as the device
        // floor's are; at the minimum's step this is the rule that it never falls.
        self.identity_steps().all(|f| {
            f.serial.checked_sub(1).is_none_or(|top| {
                next.identity_floor_from(top).is_some_and(|t| t <= f.from_ms)
            })
        })
            && self.revoked_identity_serials.iter().all(|r| {
                next.identity_floor_covers(r)
                    || next
                        .revoked_identity_serials
                        .binary_search_by_key(&r.serial, |n| n.serial)
                        .is_ok_and(|i| next.revoked_identity_serials[i].from_ms <= r.from_ms)
            })
            // `floor_from` never falls as the serial rises, so over each current step's range
            // the successor's is latest at the range's top serial (none below serial 0).
            && self.device_floor.iter().all(|f| {
                f.serial.checked_sub(1).is_none_or(|top| {
                    next.floor_from(top).is_some_and(|t| t <= f.from_ms)
                })
            })
            && self.revoked_devices.iter().all(|r| {
                next.floor_covers(r)
                    || next
                        .revoked_devices
                        .binary_search_by_key(&r.serial, |n| n.serial)
                        .is_ok_and(|i| next.revoked_devices[i].from_ms <= r.from_ms)
            })
    }

    pub fn threshold(&self, role: Roles) -> usize {
        self.thresholds.for_role(role)
    }

    pub fn is_fresh(&self, now_utc_ms: u64) -> bool {
        now_utc_ms <= self.fresh_until_ms
    }

    /// Whether an identity certificate stands for a device certificate registered at
    /// `registered_ms`; `None` (no proven time) means any revocation of the serial applies,
    /// the identity floor's included.
    pub fn identity_ok(&self, serial: u64, registered_ms: Option<u64>) -> bool {
        let before = |from_ms| registered_ms.is_some_and(|t| t < from_ms);
        self.identity_floor_from(serial).is_none_or(before)
            && self
                .revoked_identity_serials
                .iter()
                .filter(|r| r.serial == serial)
                .all(|r| before(r.from_ms))
    }

    /// The time from which the identity floor revokes `serial`: 0 below `min_identity_serial`,
    /// then the `from_ms` of the first step whose serial is above it. `None` above the last
    /// step.
    pub fn identity_floor_from(&self, serial: u64) -> Option<u64> {
        self.identity_steps()
            .find(|f| serial < f.serial)
            .map(|f| f.from_ms)
    }

    /// Whether the identity floor, its minimum included, already revokes what `r` revokes: the
    /// same certificate, from the same time or earlier.
    pub fn identity_floor_covers(&self, r: &IdentityRevocation) -> bool {
        self.identity_floor_from(r.serial)
            .is_some_and(|t| t <= r.from_ms)
    }

    /// `[[min_identity_serial, 0]] ++ identity_floor`, the minimum's step left out at 0.
    fn identity_steps(&self) -> impl Iterator<Item = FloorStep> + '_ {
        let min = FloorStep {
            serial: self.min_identity_serial,
            from_ms: 0,
        };
        (min.serial > 0)
            .then_some(min)
            .into_iter()
            .chain(self.identity_floor.iter().copied())
    }

    /// Whether a device certificate stands for data registered at `registered_ms`; `None`
    /// (no proven time) means any revocation of the serial applies, the floor's included.
    pub fn device_ok(&self, serial: u64, registered_ms: Option<u64>) -> bool {
        let before = |from_ms| registered_ms.is_some_and(|t| t < from_ms);
        self.floor_from(serial).is_none_or(before)
            && self
                .revoked_devices
                .iter()
                .filter(|r| r.serial == serial)
                .all(|r| before(r.from_ms))
    }

    /// The time from which the device floor revokes `serial`: the `from_ms` of the first
    /// step whose serial is above it. `None` above the last step, or with no floor.
    pub fn floor_from(&self, serial: u64) -> Option<u64> {
        floor_from(&self.device_floor, serial)
    }

    /// Whether the device floor already revokes what `r` revokes: the same certificate, from
    /// the same time or earlier.
    pub fn floor_covers(&self, r: &DeviceRevocation) -> bool {
        self.floor_from(r.serial).is_some_and(|t| t <= r.from_ms)
    }

    /// The keys that may sign log checkpoints (spec 3.5).
    pub fn log_keys(&self) -> impl Iterator<Item = &ReleaseKey> {
        self.release_keys.iter().filter(|k| k.roles == Roles::LOG)
    }
}

fn floor_from(steps: &[FloorStep], serial: u64) -> Option<u64> {
    steps.iter().find(|f| serial < f.serial).map(|f| f.from_ms)
}

/// A `[serial, from_ms]` pair: a floor step or a listed revocation.
fn serial_from(v: &Value) -> Result<(u64, u64), Refusal> {
    match cbor::as_array(v)? {
        [serial, from] => Ok((cbor::as_u64(serial)?, cbor::as_u64(from)?)),
        _ => Err(Refusal::Malformed),
    }
}

/// A floor's steps from key `v`, at most `cap`; none when the key is absent.
fn floor_steps(v: Option<&Value>, cap: usize) -> Result<Vec<FloorStep>, Refusal> {
    let Some(v) = v else {
        return Ok(vec![]);
    };
    let steps = cbor::as_array(v)?;
    // No floor is written by leaving the field out.
    if steps.is_empty() {
        return Err(Refusal::NonCanonical);
    }
    if steps.len() > cap {
        return Err(Refusal::TooLarge);
    }
    steps
        .iter()
        .map(|step| serial_from(step).map(|(serial, from_ms)| FloorStep { serial, from_ms }))
        .collect()
}

/// Steps strictly ascending in serial and in `from_ms`. A lower step from no earlier than a
/// higher one would revoke lower serials later than higher ones, and only on steps ascending
/// in both do the first-step and any-step readings agree.
fn rising(steps: &[FloorStep]) -> bool {
    steps
        .windows(2)
        .all(|w| w[0].serial < w[1].serial && w[0].from_ms < w[1].from_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use proptest::prelude::*;

    /// Floor steps ascending in serial and in time, from positive deltas; empty is no floor.
    fn floor() -> impl Strategy<Value = Vec<FloorStep>> {
        proptest::collection::vec((1u64..4, 1u64..4), 0..5).prop_map(|deltas| {
            let (mut serial, mut from_ms) = (0, 0);
            deltas
                .into_iter()
                .map(|(ds, dt)| {
                    serial += ds;
                    from_ms += dt;
                    FloorStep { serial, from_ms }
                })
                .collect()
        })
    }

    /// Device revocations strictly ascending by serial, over the floors' serials and times.
    fn revocations() -> impl Strategy<Value = Vec<DeviceRevocation>> {
        proptest::collection::btree_map(0u64..16, 0u64..16, 0..5).prop_map(|m| {
            m.into_iter()
                .map(|(serial, from_ms)| DeviceRevocation { serial, from_ms })
                .collect()
        })
    }

    /// A minimum and identity floor steps above it, ascending from 1 ms.
    fn identity() -> impl Strategy<Value = (u64, Vec<FloorStep>)> {
        (0u64..4, floor()).prop_map(|(min, steps)| {
            let steps = steps
                .into_iter()
                .map(|f| FloorStep {
                    serial: min + f.serial,
                    from_ms: f.from_ms,
                })
                .collect();
            (min, steps)
        })
    }

    fn identity_store((min, steps): (u64, Vec<FloorStep>)) -> TrustStore {
        TrustStore {
            min_identity_serial: min,
            identity_floor: steps,
            ..store(vec![], vec![])
        }
    }

    /// Whether `new`'s identity floor revokes every serial `old`'s does, from the same time or
    /// earlier, checked serial by serial up to one past the highest step.
    fn identity_floor_pointwise(old: &TrustStore, new: &TrustStore) -> bool {
        let top = old
            .identity_steps()
            .chain(new.identity_steps())
            .map(|f| f.serial)
            .max()
            .unwrap_or(0);
        (0..=top + 1).all(|s| match old.identity_floor_from(s) {
            None => true,
            Some(t) => new.identity_floor_from(s).is_some_and(|n| n <= t),
        })
    }

    /// The earliest time `store` revokes identity `serial` from, by its floor or its list.
    fn identity_revoked_from(store: &TrustStore, serial: u64) -> Option<u64> {
        let listed = store
            .revoked_identity_serials
            .iter()
            .find(|r| r.serial == serial)
            .map(|r| r.from_ms);
        [store.identity_floor_from(serial), listed]
            .into_iter()
            .flatten()
            .min()
    }

    fn store(device_floor: Vec<FloorStep>, revoked_devices: Vec<DeviceRevocation>) -> TrustStore {
        TrustStore {
            version: 1,
            fresh_until_ms: 0,
            release_keys: vec![],
            thresholds: Thresholds::ONE,
            min_identity_serial: 0,
            identity_floor: vec![],
            revoked_identity_serials: vec![],
            min_full_version: 2,
            appliance_tls_root: None,
            device_floor,
            revoked_devices,
        }
    }

    /// Whether `new`'s floor revokes every serial `old`'s does, from the same time or
    /// earlier, checked serial by serial up to one past the highest step.
    fn floor_pointwise(old: &TrustStore, new: &TrustStore) -> bool {
        let top = old
            .device_floor
            .iter()
            .chain(&new.device_floor)
            .map(|f| f.serial)
            .max()
            .unwrap_or(0);
        (0..=top + 1).all(|s| match old.floor_from(s) {
            None => true,
            Some(t) => new.floor_from(s).is_some_and(|n| n <= t),
        })
    }

    /// The earliest time `store` revokes device `serial` from, by its floor or its list.
    fn revoked_from(store: &TrustStore, serial: u64) -> Option<u64> {
        let listed = store
            .revoked_devices
            .iter()
            .find(|r| r.serial == serial)
            .map(|r| r.from_ms);
        [store.floor_from(serial), listed]
            .into_iter()
            .flatten()
            .min()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2000))]

        /// The successor's floor check, made only at the top serial of each current step,
        /// is the pointwise rule: every serial revoked no later than before.
        #[test]
        fn the_floor_check_is_pointwise(old in floor(), new in floor()) {
            let (old, new) = (store(old, vec![]), store(new, vec![]));
            prop_assert_eq!(old.revocation_grows_to(&new), floor_pointwise(&old, &new));
        }

        /// The identity floor's check, with the minimum as its step at time 0, is the
        /// pointwise rule too: every identity serial revoked no later than before.
        #[test]
        fn the_identity_floor_check_is_pointwise(old in identity(), new in identity()) {
            let (old, new) = (identity_store(old), identity_store(new));
            prop_assert_eq!(
                old.revocation_grows_to(&new),
                identity_floor_pointwise(&old, &new)
            );
        }

        /// With listed identity revocations too, as for devices below.
        #[test]
        fn an_identity_revocation_leaves_only_where_it_is_revoked_as_early(
            old_floor in identity(),
            new_floor in identity(),
            old_list in revocations(),
            new_list in revocations(),
        ) {
            let listed = |floor, list: Vec<DeviceRevocation>| TrustStore {
                revoked_identity_serials: list
                    .into_iter()
                    .map(|r| IdentityRevocation { serial: r.serial, from_ms: r.from_ms })
                    .collect(),
                ..identity_store(floor)
            };
            let (old, new) = (listed(old_floor, old_list), listed(new_floor, new_list));
            let pointwise = identity_floor_pointwise(&old, &new)
                && old
                    .revoked_identity_serials
                    .iter()
                    .all(|r| identity_revoked_from(&new, r.serial).is_some_and(|t| t <= r.from_ms));
            prop_assert_eq!(old.revocation_grows_to(&new), pointwise);
        }

        /// With listed revocations too: each one leaves only where the successor, by its
        /// floor or its list, still revokes that serial from the same time or earlier.
        #[test]
        fn a_revocation_leaves_only_where_it_is_revoked_as_early(
            old_floor in floor(),
            new_floor in floor(),
            old_list in revocations(),
            new_list in revocations(),
        ) {
            let (old, new) = (store(old_floor, old_list), store(new_floor, new_list));
            let pointwise = floor_pointwise(&old, &new)
                && old
                    .revoked_devices
                    .iter()
                    .all(|r| revoked_from(&new, r.serial).is_some_and(|t| t <= r.from_ms));
            prop_assert_eq!(old.revocation_grows_to(&new), pointwise);
        }
    }
}
