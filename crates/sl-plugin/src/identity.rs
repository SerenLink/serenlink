//! What makes the device this device: its key's seed, the id it was registered under, and the
//! number of this boot. Each is a small file, written whole, synced and renamed into place.
//!
//! A file that is damaged or cannot be read is never taken for one that is not there.
use std::fs;
use std::io;
use std::path::PathBuf;

use crate::files::{create_dir_durable, read_if_there, replace, sync_dir};
use crate::spare::{Spares, is_full, write_over};

#[derive(Debug)]
pub enum IdentityError {
    Io(io::Error),
    /// There is no seed, but there is something that is only made after it. The device had a key,
    /// and the server knows it by that one.
    SeedLost,
    /// The seed's file does not hold a seed, or did not read back as written.
    SeedDamaged,
    /// The device id's file does not hold one.
    DeviceDamaged,
    /// The newest boot has the last id there is.
    NoBootLeft,
    /// The system gave no random numbers.
    Random,
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "the plugin's files: {e}"),
            Self::SeedLost => f.write_str(
                "the device key is missing, but there is data of the device it belongs to: \
                 restore the file \"seed\", or move the plugin's data away to start as a new device",
            ),
            Self::SeedDamaged => f.write_str(
                "the device key's file \"seed\" is damaged: restore it, or move the plugin's data \
                 away to start as a new device",
            ),
            Self::DeviceDamaged => f.write_str(
                "the file \"device\" is damaged: delete it if the device id in the settings is the \
                 one that the data here was recorded under",
            ),
            Self::NoBootLeft => f.write_str("the count of starts in the file \"boot\" is at its end"),
            Self::Random => f.write_str("the system gives no random numbers"),
        }
    }
}

impl From<io::Error> for IdentityError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// The plugin's folder: `seed`, `device`, `boot`, and the log under `log`.
#[derive(Clone, Debug)]
pub struct Home(PathBuf);

impl Home {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self(dir.into())
    }

    pub fn log(&self) -> PathBuf {
        self.0.join("log")
    }

    /// For a full disk: without its device id nothing is uploaded, and without a boot id the plugin
    /// does not start.
    fn spares(&self) -> Spares {
        Spares::of(&self.log())
    }

    fn read(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        read_if_there(&self.0.join(name))
    }

    /// The device's seed, made on the first start. Called before the others: it makes the folder.
    pub fn seed(&self) -> Result<[u8; 32], IdentityError> {
        create_dir_durable(&self.0)?;
        if let Some(seed) = self.held_seed()? {
            // The start that made it may have been killed before its last sync, and from now on
            // the server knows the device by it.
            sync_dir(&self.0)?;
            return Ok(seed);
        }
        for later in ["log", "boot", "device"] {
            // Not `exists`, which takes an error for a no. A link that leads nowhere is there too.
            match fs::symlink_metadata(self.0.join(later)) {
                Ok(_) => return Err(IdentityError::SeedLost),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| IdentityError::Random)?;
        replace(&self.0, "seed", &seed)?;
        // Before anything is signed with it: what the disk holds is what counts from now on.
        match self.held_seed()? {
            Some(held) if held == seed => Ok(seed),
            _ => Err(IdentityError::SeedDamaged),
        }
    }

    fn held_seed(&self) -> Result<Option<[u8; 32]>, IdentityError> {
        let Some(held) = self.read("seed")? else {
            return Ok(None);
        };
        // Zeros are what some file systems leave of a file that a power cut damaged, and a key
        // that anyone knows.
        let seed = held.try_into().ok().filter(|seed| *seed != [0; 32]);
        seed.map(Some).ok_or(IdentityError::SeedDamaged)
    }

    /// The device id this folder's log was first uploaded under.
    pub fn device_id(&self) -> Result<Option<[u8; 16]>, IdentityError> {
        let Some(held) = self.read("device")? else {
            return Ok(None);
        };
        let id = held.try_into().map_err(|_| IdentityError::DeviceDamaged)?;
        Ok(Some(id))
    }

    pub fn set_device_id(&self, id: [u8; 16]) -> Result<(), IdentityError> {
        Ok(self.spares().replace(&self.0, "device", &id)?)
    }

    /// The id of a boot that starts now: above every one before, and above `newest`, the log's.
    /// It is on the disk before it is given out, so a kill can pass an id over but not use it
    /// twice. If the count is damaged or gone, `newest` alone puts it right: the engine refuses
    /// an id that is not above it, and names it.
    pub fn next_boot(&self, newest: u32) -> Result<u32, IdentityError> {
        let last = self
            .read("boot")?
            .and_then(|b| b.try_into().ok())
            .map_or(0, u32::from_le_bytes);
        let next = last.max(newest).checked_add(1);
        let next = next.ok_or(IdentityError::NoBootLeft)?;
        let id = next.to_le_bytes();
        match self.spares().replace(&self.0, "boot", &id) {
            // Nothing is held back either. A start that is refused is not tried again, and nothing
            // would be recorded even once there is room. So the id goes over the last one: four
            // bytes in one sector, and a count that is damaged after all is found in the log.
            Err(e) if is_full(&e) => write_over(&self.0.join("boot"), &id).map_err(|_| e)?,
            done => done?,
        }
        Ok(next)
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
