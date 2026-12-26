//! Where a download goes: a trust store, held in memory until it is whole. The plugin takes no
//! other artifact: SignalK updates it, and it has no tables or configuration of its own yet.
use sl_core::sink::{ApplyResult, ArtifactSink, SinkError};
use sl_proto::artifact::ArtifactKind;
use sl_proto::manifest::Manifest;

#[derive(Debug, Default)]
pub struct TrustSink(Option<(u32, Vec<u8>)>);

impl ArtifactSink for TrustSink {
    fn progress(&self, kind: ArtifactKind) -> Option<(u32, u64)> {
        let (version, held) = self.0.as_ref().filter(|_| kind == ArtifactKind::Trust)?;
        Some((*version, held.len() as u64))
    }

    fn begin(&mut self, m: &Manifest) -> Result<(), SinkError> {
        if m.kind != ArtifactKind::Trust {
            return Err(SinkError::Full);
        }
        self.0 = Some((m.version, Vec::new()));
        Ok(())
    }

    fn write(&mut self, kind: ArtifactKind, offset: u64, bytes: &[u8]) -> Result<(), SinkError> {
        let held = self.0.as_mut().filter(|_| kind == ArtifactKind::Trust);
        let (_, held) = held.ok_or(SinkError::Io)?;
        let at = usize::try_from(offset).map_err(|_| SinkError::Io)?;
        if at > held.len() {
            return Err(SinkError::Io);
        }
        held.truncate(at);
        held.extend_from_slice(bytes);
        Ok(())
    }

    fn read(&self, kind: ArtifactKind, offset: u64, buf: &mut [u8]) -> Result<usize, SinkError> {
        let held = self.0.as_ref().filter(|_| kind == ArtifactKind::Trust);
        let (_, held) = held.ok_or(SinkError::Io)?;
        let at = usize::try_from(offset)
            .map_err(|_| SinkError::Io)?
            .min(held.len());
        let n = buf.len().min(held.len() - at);
        buf[..n].copy_from_slice(&held[at..at + n]);
        Ok(n)
    }

    /// The engine makes a trust store active itself; nothing else gets this far.
    fn apply(&mut self, _: &Manifest) -> ApplyResult {
        ApplyResult::Failed
    }
}
