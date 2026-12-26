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

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(kind: ArtifactKind, version: u32) -> Manifest {
        Manifest {
            kind,
            version,
            hardware_id: String::new(),
            size: 6,
            sha256: [0; 32],
            protocol_versions: Vec::new(),
            fresh_until_ms: None,
        }
    }

    #[test]
    fn a_trust_store_is_held_and_nothing_else() {
        const TRUST: ArtifactKind = ArtifactKind::Trust;
        let mut sink = TrustSink::default();
        let mut buf = [0; 4];
        assert_eq!(sink.progress(TRUST), None);
        assert_eq!(sink.write(TRUST, 0, b"abc"), Err(SinkError::Io));
        assert_eq!(sink.read(TRUST, 0, &mut buf), Err(SinkError::Io));
        sink.begin(&manifest(TRUST, 3)).unwrap();
        sink.write(TRUST, 0, b"abc").unwrap();
        // A hole would hold bytes that nobody sent.
        assert_eq!(sink.write(TRUST, 4, b"e"), Err(SinkError::Io));
        sink.write(TRUST, 3, b"def").unwrap();
        // A download that was whole goes on at its last byte.
        sink.write(TRUST, 5, b"F").unwrap();
        assert_eq!(sink.progress(TRUST), Some((3, 6)));
        assert_eq!(sink.read(TRUST, 1, &mut buf), Ok(4));
        assert_eq!(&buf, b"bcde");
        assert_eq!(sink.read(TRUST, 4, &mut buf), Ok(2));
        assert_eq!(&buf[..2], b"eF");
        assert_eq!(sink.read(TRUST, 9, &mut buf), Ok(0));
        for kind in ArtifactKind::FETCH_ORDER {
            if kind != TRUST {
                assert_eq!(sink.begin(&manifest(kind, 9)), Err(SinkError::Full));
                assert_eq!(sink.write(kind, 0, b"x"), Err(SinkError::Io));
                assert_eq!(sink.read(kind, 0, &mut buf), Err(SinkError::Io));
                assert_eq!(sink.progress(kind), None);
            }
        }
        // What was refused took nothing away, and a new version starts over.
        assert_eq!(sink.progress(TRUST), Some((3, 6)));
        sink.begin(&manifest(TRUST, 4)).unwrap();
        assert_eq!(sink.progress(TRUST), Some((4, 0)));
        assert_eq!(sink.apply(&manifest(TRUST, 4)), ApplyResult::Failed);
    }
}
