//! What makes the device this device: its key's seed, the id it was registered under, and the
//! number of this boot. Each is a small file, written whole, synced and renamed into place.
use std::fs;
use std::io;
use std::path::PathBuf;

use crate::files::{create_dir_durable, replace};

#[derive(Debug)]
pub enum IdentityError {
    Io(io::Error),
    /// There is a log but no seed. The log's frames are signed with the lost key's id, so a new
    /// seed would leave data that no server can take.
    SeedLost,
    /// The seed's file is not 32 bytes, or did not read back as written.
    SeedDamaged,
    /// The system gave no random numbers.
    Random,
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "the plugin's files: {e}"),
            Self::SeedLost => f.write_str(
                "the device key is missing, but there is recorded data signed with it: \
                 restore the file \"seed\", or move the plugin's data away to start as a new device",
            ),
            Self::SeedDamaged => f.write_str("the device key's file \"seed\" is damaged"),
            Self::Random => f.write_str("the system gives no random numbers"),
        }
    }
}

impl From<io::Error> for IdentityError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// The plugin's directory: `seed`, `device`, `boot`, and the log under `log`.
#[derive(Clone, Debug)]
pub struct Home(PathBuf);

impl Home {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self(dir.into())
    }

    pub fn log(&self) -> PathBuf {
        self.0.join("log")
    }

    fn read(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        match fs::read(self.0.join(name)) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The device's seed, made on the first start.
    pub fn seed(&self) -> Result<[u8; 32], IdentityError> {
        create_dir_durable(&self.0)?;
        if let Some(held) = self.read("seed")? {
            return held.try_into().map_err(|_| IdentityError::SeedDamaged);
        }
        if self.log().exists() {
            return Err(IdentityError::SeedLost);
        }
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| IdentityError::Random)?;
        replace(&self.0, "seed", &seed)?;
        // Before anything is signed with it: what the disk holds is what counts from now on.
        match self.read("seed")? {
            Some(held) if held == seed => Ok(seed),
            _ => Err(IdentityError::SeedDamaged),
        }
    }

    /// The device id this directory's log was first uploaded under.
    pub fn device_id(&self) -> Result<Option<[u8; 16]>, IdentityError> {
        Ok(self.read("device")?.and_then(|b| b.try_into().ok()))
    }

    pub fn set_device_id(&self, id: [u8; 16]) -> Result<(), IdentityError> {
        Ok(replace(&self.0, "device", &id)?)
    }

    /// The id of a boot that starts now: above every one before, and above `newest`, the log's.
    /// It is on disk before it is used. A damaged count is one that `newest` puts right.
    pub fn next_boot(&self, newest: u32) -> Result<u32, IdentityError> {
        let last = self
            .read("boot")?
            .and_then(|b| b.try_into().ok())
            .map_or(0, u32::from_le_bytes);
        let next = last.max(newest).saturating_add(1);
        replace(&self.0, "boot", &next.to_le_bytes())?;
        Ok(next)
    }
}

/// A device id as a person writes it: 32 hexadecimal digits, with or without a UUID's hyphens.
pub fn parse_device_id(text: &str) -> Option<[u8; 16]> {
    let digits: Vec<u8> = text
        .trim()
        .bytes()
        .filter(|b| *b != b'-')
        .map(|b| (b as char).to_digit(16).map(|d| d as u8))
        .collect::<Option<_>>()?;
    let bytes: Vec<u8> = digits
        .chunks_exact(2)
        .map(|pair| pair[0] << 4 | pair[1])
        .collect();
    if digits.len() != 32 {
        return None;
    }
    bytes.try_into().ok()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
