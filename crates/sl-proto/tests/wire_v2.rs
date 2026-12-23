use prost::Message;
use sl_proto::wire::{Ack, Body, Envelope, Frame, Mark, Rewind, UpdateRequired, Welcome};

fn frame() -> Frame {
    Frame {
        class: 1,
        first_seq: 10,
        end_seq: 14,
        cursor_seq: Some(7),
        chain_after: vec![7; 32],
        frame: vec![1, 2, 3],
        check: vec![],
    }
    .with_check()
}

#[test]
fn a_frame_and_an_update_required_travel_under_their_tags() {
    let bytes = Envelope::of(Body::Frame(frame())).encode_to_vec();
    assert_eq!(bytes[0], 14 << 3 | 2);
    assert_eq!(
        Envelope::decode(&bytes[..]).unwrap().body,
        Some(Body::Frame(frame()))
    );
    let u = Envelope::of(Body::UpdateRequired(UpdateRequired {
        protocol_versions: vec![2],
    }));
    assert_eq!(u.encode_to_vec(), [15 << 3 | 2, 3, 0x0A, 1, 2]);
}

#[test]
fn every_field_of_a_frame_is_under_its_check() {
    let changes: [fn(&mut Frame); 6] = [
        |f| f.class ^= 1,
        |f| f.first_seq ^= 1,
        |f| f.end_seq ^= 1,
        |f| f.cursor_seq = Some(11),
        |f| f.chain_after[31] ^= 1,
        |f| f.frame[2] ^= 1,
    ];
    assert!(frame().is_intact());
    for change in changes {
        let mut f = frame();
        change(&mut f);
        assert!(!f.is_intact(), "{f:?}");
    }
}

/// The construction, written out again from the spec: a context, then fixed-width
/// little-endian integers, and lengths before bytes and lists.
#[test]
fn the_checks_are_the_spec_s_bytes() {
    use sha2::{Digest, Sha256};
    let first8 = |parts: &[&[u8]]| Sha256::digest(parts.concat())[..8].to_vec();
    let ack = Ack {
        class: 2,
        committed_next: 9,
        backed_up_next: 4,
        check: vec![],
    };
    let want = first8(&[
        b"serenlink-p2-ack",
        &2u32.to_le_bytes(),
        &9u64.to_le_bytes(),
        &4u64.to_le_bytes(),
    ]);
    assert_eq!(ack.check_v2().to_vec(), want);
    let rewind = Rewind {
        class: 2,
        from_seq: 9,
        check: vec![],
    };
    let want = first8(&[
        b"serenlink-p2-rewind",
        &2u32.to_le_bytes(),
        &9u64.to_le_bytes(),
    ]);
    assert_eq!(rewind.check_v2().to_vec(), want);
    let welcome = Welcome {
        protocol_version: 2,
        state: 1,
        server_time_ms: 5,
        epoch: vec![6; 16],
        marks: vec![Mark {
            class: 0,
            committed_next: 3,
            backed_up_next: 1,
            chain: vec![8; 32],
        }],
        check: vec![],
        protocol_versions: vec![2, 3],
    };
    let want = first8(&[
        b"serenlink-p2-welcome",
        &2u32.to_le_bytes(),
        &1i32.to_le_bytes(),
        &5u64.to_le_bytes(),
        &16u32.to_le_bytes(),
        &[6; 16],
        &1u32.to_le_bytes(),
        &0u32.to_le_bytes(),
        &3u64.to_le_bytes(),
        &1u64.to_le_bytes(),
        &32u32.to_le_bytes(),
        &[8; 32],
        &2u32.to_le_bytes(),
        &2u32.to_le_bytes(),
        &3u32.to_le_bytes(),
    ]);
    assert_eq!(welcome.check_v2().to_vec(), want);
    let want = first8(&[
        b"serenlink-p2-frame",
        &1u32.to_le_bytes(),
        &10u64.to_le_bytes(),
        &14u64.to_le_bytes(),
        &7u64.to_le_bytes(),
        &32u32.to_le_bytes(),
        &[7; 32],
        &3u32.to_le_bytes(),
        &[1, 2, 3],
    ]);
    assert_eq!(frame().check_v2().to_vec(), want);
}

proptest::proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(data in proptest::collection::vec(proptest::num::u8::ANY, 0..600)) {
        if let Ok(Envelope { body: Some(Body::Frame(f)) }) = Envelope::decode(&data[..]) {
            let _ = f.is_intact();
        }
    }
}
