# 0021. A quarantined frame is kept, then acknowledged

Date: 2026-12-22. Status: accepted. Spec: `docs/specs/2026-12-22-device-engine-and-protocol-2-design.md`
section 5.3. Corrects the format spec's section 7.

## Context

A frame can arrive as the device sent it and still be unacceptable: a bad signature, an unknown codec, a block that does not decode. The format spec said the server quarantines it "as today and does not acknowledge it", but the server of the day did acknowledge it. Without an Ack the device sends the same frame for ever, and nothing behind it in that class is uploaded.

## Options

- Keep the bytes, then acknowledge.
- Never acknowledge.
- Acknowledge all but bad signatures.

## Decision

Keep the bytes, then acknowledge (the owner, 2026-12-22). A frame damaged on the way is not quarantined and is never acknowledged: the device still holds a good copy. When a class's quarantine is full, the server grants that class no credit until kept frames are released, so nothing is discarded and nothing more is taken.

## Consequences

- One bad frame cannot block a class. The kept bytes can be processed again after a fix.
- The upload message repeats the frame's class, range and chain outside the signature, so that the mark can move past a frame that does not open.
- A quarantined frame is not evidence until it opens.
- A class that only ever sends bad frames fills its quota, then waits, and the device keeps its data. The other classes go on. If the device's log fills meanwhile, it evicts lower classes first, and declares it.
