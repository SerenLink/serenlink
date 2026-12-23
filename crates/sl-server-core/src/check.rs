//! The checks a frame passes before it reaches the core (spec 5.3). They need no state but the
//! device's public key, which `Core::session_key` gives, so the shell runs them in the
//! connection task, off the core's thread, and `SyncGateway` runs the same function inline.
//! Opening a frame (its signature, its blocks and its chain) is the costly step, and it happens
//! only here.
use sl_proto::ids::Class;
use sl_proto::v2::frame::{ChainHash, FrameHeader, MAX_FRAME_BYTES, MAX_FRAME_RECORDS, open};
use sl_proto::v2::refusal::Refusal;
use sl_proto::wire::Frame;

use crate::types::DeviceKey;

/// Length of a message's check (spec 5.1).
const CHECK_BYTES: usize = 8;

/// What a frame says of itself outside its signature, once its check has matched and every
/// field has the size it must. It places the frame against the class's mark; the signed header
/// has to agree with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outer {
    pub class: Class,
    pub first_seq: u64,
    pub end_seq: u64,
    pub cursor_seq: u64,
    pub chain_after: ChainHash,
}

/// Why a frame is kept as it came instead of being stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineReason {
    /// It does not open under the device's key.
    Refused(Refusal),
    /// Its signed header has another class, range or chain than its outer fields.
    OuterMismatch,
    /// Its signed header names another device.
    WrongDevice,
    /// Its signed header names an epoch other than the device's current one. Only the core can
    /// tell, so `check_frame` never returns it.
    WrongEpoch,
}

// `Intact` is nearly every verdict, and one is made for each frame and moved on: a box would
// cost an allocation and save nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
pub enum Verdict {
    /// Closes the session without an alert: a class this server does not know, no check or no
    /// cursor, a check or chain of the wrong size, a frame over `MAX_FRAME_BYTES`, or an end that is not
    /// 1 to `MAX_FRAME_RECORDS` above the start.
    Malformed,
    /// The frame does not match its check: damaged on the way. Nothing in it is believed but
    /// the class and first sequence it names, for the alert.
    Damaged { class: Class, first_seq: u64 },
    /// The frame is as the device sent it. The core looks at `opened` only if the frame is new.
    /// `frame` holds the signed bytes as they arrived, which are what is stored.
    Intact {
        outer: Outer,
        opened: Result<FrameHeader, QuarantineReason>,
        frame: Vec<u8>,
    },
}

/// Check one frame from `device`, whose key is `public_key`: the rows of spec 5.3 that need no
/// state, in their order.
///
/// It opens every intact frame, resends included, though the core ignores what a resend opened
/// to. Without state it cannot tell a resend, so a shell that limits this work has to count
/// resends as well.
pub fn check_frame(frame: Frame, device: &DeviceKey, public_key: &[u8; 32]) -> Verdict {
    let Some(class) = Class::from_u32(frame.class) else {
        return Verdict::Malformed;
    };
    let (false, Some(cursor_seq), Ok(chain_after)) = (
        frame.check.len() != CHECK_BYTES,
        frame.cursor_seq,
        ChainHash::try_from(frame.chain_after.as_slice()),
    ) else {
        return Verdict::Malformed;
    };
    let count = frame.end_seq.checked_sub(frame.first_seq);
    if frame.frame.len() > MAX_FRAME_BYTES
        || !count.is_some_and(|n| (1..=u64::from(MAX_FRAME_RECORDS)).contains(&n))
    {
        return Verdict::Malformed;
    }
    if frame.check != frame.fields_check() {
        return Verdict::Damaged {
            class,
            first_seq: frame.first_seq,
        };
    }
    let outer = Outer {
        class,
        first_seq: frame.first_seq,
        end_seq: frame.end_seq,
        cursor_seq,
        chain_after,
    };
    let opened = match open(&frame.frame, public_key) {
        Err(refusal) => Err(QuarantineReason::Refused(refusal)),
        Ok(opened) => agrees(opened.header, &outer, device),
    };
    Verdict::Intact {
        outer,
        opened,
        frame: frame.frame,
    }
}

fn agrees(
    header: FrameHeader,
    outer: &Outer,
    device: &DeviceKey,
) -> Result<FrameHeader, QuarantineReason> {
    let signed = (
        header.class,
        header.first_seq,
        header.end_seq,
        header.chain_after,
    );
    if signed
        != (
            outer.class,
            outer.first_seq,
            outer.end_seq,
            outer.chain_after,
        )
    {
        return Err(QuarantineReason::OuterMismatch);
    }
    if header.device_id != *device {
        return Err(QuarantineReason::WrongDevice);
    }
    Ok(header)
}

/// Where a frame falls against the class's mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    OutOfOrder,
    Resend,
    Conflict,
    New,
}

/// Place a frame against `mark`, the end of what was accepted, and the chain there (spec 5.3,
/// rows 4 to 6).
pub fn place(mark: u64, chain: Option<&ChainHash>, o: &Outer) -> Place {
    if o.end_seq <= mark {
        let other = o.end_seq == mark && chain.is_some_and(|c| *c != o.chain_after);
        return if other {
            Place::Conflict
        } else {
            Place::Resend
        };
    }
    if o.cursor_seq != mark {
        return Place::OutOfOrder;
    }
    if o.first_seq < mark {
        Place::Conflict
    } else {
        Place::New
    }
}
