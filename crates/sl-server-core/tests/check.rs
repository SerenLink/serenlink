use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::ids::Class;
use sl_proto::v2::block::Block;
use sl_proto::v2::frame::{MAX_FRAME_BYTES, MAX_FRAME_RECORDS};
use sl_proto::v2::refusal::Refusal;
use sl_proto::value::Value;
use sl_proto::wire::Frame;
use sl_server_core::check::{Outer, Place, QuarantineReason, Verdict, check_frame, place};
use sl_server_core::test_identity::{SealAs, frame_of};

const DEVICE: [u8; 16] = [0xd1; 16];
const START: [u8; 32] = [0; 32];

fn signer() -> KeySigner {
    KeySigner::from_seed([5; 32])
}

/// A P1 frame of `DEVICE` at sequence 4 holding one block of `records` records.
fn sealed_by(signer: &KeySigner, device: [u8; 16], records: u32) -> Frame {
    let mut block = Block::new(1, 1, 0);
    for i in 0..records {
        block.push_sample(i, None, 0, Value::Bool(true));
    }
    let seal_as = SealAs {
        device,
        epoch: [1; 16],
        class: Class::P1,
        first_seq: 4,
        chain_before: START,
    };
    frame_of(signer, &seal_as, &[block])
}

fn frame(records: u32) -> Frame {
    sealed_by(&signer(), DEVICE, records)
}

fn check(f: Frame) -> Verdict {
    check_frame(f, &DEVICE, &signer().public_key())
}

fn quarantined(f: Frame) -> QuarantineReason {
    let sent = f.frame.clone();
    match check(f) {
        Verdict::Intact {
            opened: Err(reason),
            frame,
            ..
        } => {
            assert_eq!(frame, sent, "kept as it came");
            reason
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_intact_frame_carries_its_place_its_header_and_its_bytes() {
    let f = frame(3);
    let Verdict::Intact {
        outer,
        opened,
        frame,
    } = check(f.clone())
    else {
        panic!("intact")
    };
    let expected = Outer {
        class: Class::P1,
        first_seq: 4,
        end_seq: 7,
        cursor_seq: 4,
        chain_after: f.chain_after.as_slice().try_into().unwrap(),
    };
    assert_eq!(outer, expected);
    let header = opened.expect("it opens");
    assert_eq!((header.device_id, header.epoch), (DEVICE, [1; 16]));
    assert_eq!((header.first_seq, header.end_seq), (4, 7));
    assert_eq!(
        frame, f.frame,
        "the bytes as they arrived are what is stored"
    );
}

#[test]
fn what_cannot_be_believed_or_placed_is_malformed() {
    let cases: [fn(&mut Frame); 7] = [
        |f| f.class = 9,
        |f| f.chain_after = vec![1; 31],
        |f| f.cursor_seq = None,
        |f| f.end_seq = f.first_seq,
        |f| f.end_seq = f.first_seq - 1,
        |f| f.end_seq = f.first_seq + u64::from(MAX_FRAME_RECORDS) + 1,
        |f| f.frame = vec![0; MAX_FRAME_BYTES + 1],
    ];
    for (i, change) in cases.into_iter().enumerate() {
        let mut f = frame(1);
        change(&mut f);
        assert_eq!(check(f.with_check()), Verdict::Malformed, "case {i}");
    }
    let mut f = frame(1);
    f.check.pop();
    assert_eq!(check(f.clone()), Verdict::Malformed, "a short check");
    f.check.clear();
    assert_eq!(check(f), Verdict::Malformed, "no check");
}

#[test]
fn the_largest_frame_and_the_widest_range_are_looked_at() {
    let mut f = frame(1);
    f.end_seq = f.first_seq + u64::from(MAX_FRAME_RECORDS);
    assert_eq!(
        quarantined(f.with_check()),
        QuarantineReason::OuterMismatch,
        "taken for a frame, and not the range that was signed"
    );
    let mut f = frame(1);
    f.frame = vec![0; MAX_FRAME_BYTES];
    assert!(matches!(
        quarantined(f.with_check()),
        QuarantineReason::Refused(_)
    ));
}

#[test]
fn a_frame_that_fails_its_check_is_damage_and_names_what_it_claims() {
    let damage: [fn(&mut Frame); 6] = [
        |f| f.first_seq = 3,
        |f| f.end_seq += 1,
        |f| f.class = 2,
        |f| f.cursor_seq = Some(0),
        |f| f.chain_after[3] ^= 4,
        |f| f.frame[3] ^= 4,
    ];
    for change in damage {
        let mut f = frame(1);
        change(&mut f);
        let expected = Verdict::Damaged {
            class: Class::from_u32(f.class).unwrap(),
            first_seq: f.first_seq,
        };
        assert_eq!(check(f), expected);
    }
}

#[test]
fn a_frame_that_does_not_open_says_why() {
    let forged = sealed_by(&KeySigner::from_seed([6; 32]), DEVICE, 1);
    assert_eq!(
        quarantined(forged),
        QuarantineReason::Refused(Refusal::BadSignature)
    );
    let mut junk = frame(1);
    junk.frame = vec![0xff; 40];
    assert_eq!(
        quarantined(junk.with_check()),
        QuarantineReason::Refused(Refusal::Malformed)
    );
}

#[test]
fn a_header_that_is_not_what_was_sent_is_a_mismatch() {
    let lies: [fn(&mut Frame); 4] = [
        |f| f.class = 0,
        |f| f.first_seq -= 1,
        |f| f.end_seq += 1,
        |f| f.chain_after[0] ^= 1,
    ];
    for (i, lie) in lies.into_iter().enumerate() {
        let mut f = frame(1);
        lie(&mut f);
        assert_eq!(
            quarantined(f.with_check()),
            QuarantineReason::OuterMismatch,
            "lie {i}"
        );
    }
    let another = sealed_by(&signer(), [0xd2; 16], 1);
    assert_eq!(quarantined(another), QuarantineReason::WrongDevice);
}

#[test]
fn a_frame_is_placed_by_the_mark_and_the_chain_there() {
    let chain = [1; 32];
    let at = |first_seq, end_seq, cursor_seq, chain_after| Outer {
        class: Class::P0,
        first_seq,
        end_seq,
        cursor_seq,
        chain_after,
    };
    for (outer, expected) in [
        (at(10, 12, 10, [2; 32]), Place::New),
        (at(15, 16, 10, [2; 32]), Place::New),
        (at(12, 13, 12, [2; 32]), Place::OutOfOrder),
        (at(9, 12, 9, [2; 32]), Place::OutOfOrder),
        (at(9, 12, 10, [2; 32]), Place::Conflict),
        (at(8, 10, 8, chain), Place::Resend),
        (at(8, 10, 8, [2; 32]), Place::Conflict),
        (at(7, 9, 7, [2; 32]), Place::Resend),
    ] {
        assert_eq!(place(10, Some(&chain), &outer), expected, "{outer:?}");
    }
    assert_eq!(place(10, None, &at(8, 10, 8, [2; 32])), Place::Resend);
}
