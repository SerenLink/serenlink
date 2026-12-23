use prost::Message;
use sl_proto::auth::{KeySigner, Signer, auth_message, verify};
use sl_proto::wire::{
    Ack, Auth, Body, Challenge, Credit, Cursor, DeviceState, Envelope, Frame, Hello,
    MIN_FRAME_CHARGE, Mark, PROTOCOL_VERSION, Resync, Rewind, UpdateRequired, Welcome,
    frame_charge,
};

fn every_body() -> Vec<Body> {
    vec![
        Body::Hello(Hello {
            protocol_versions: vec![PROTOCOL_VERSION],
            device_id: vec![1; 16],
            epoch: vec![2; 16],
            cursors: vec![Cursor {
                class: 0,
                first_retained_seq: 5,
                next_seq: 9,
            }],
            firmware_version: 3,
            config_version: 4,
            table_version: 5,
            trust_version: 6,
            ..Default::default()
        }),
        Body::Challenge(Challenge {
            nonce: vec![7; 32],
            identity_cert: vec![8; 4],
            identity_sig: vec![10; 64],
        }),
        Body::Auth(Auth {
            signature: vec![9; 64],
        }),
        Body::Welcome(Welcome {
            protocol_version: PROTOCOL_VERSION,
            state: DeviceState::Hold as i32,
            server_time_ms: 1_794_487_144_000,
            epoch: vec![2; 16],
            marks: vec![Mark {
                class: 1,
                committed_next: 40,
                backed_up_next: 30,
                chain: vec![6; 32],
            }],
            check: vec![7; 8],
            ..Default::default()
        }),
        Body::Frame(sample_frame()),
        Body::Ack(Ack {
            class: 0,
            committed_next: 112,
            backed_up_next: 100,
            check: vec![8; 8],
        }),
        Body::Rewind(Rewind {
            class: 1,
            from_seq: 77,
            check: vec![9; 8],
        }),
        Body::Credit(Credit {
            class: 0,
            bytes: 65_536,
        }),
        Body::Resync(Resync {}),
    ]
}

#[test]
fn every_message_round_trips() {
    for body in every_body() {
        let bytes = Envelope::of(body.clone()).encode_to_vec();
        assert_eq!(Envelope::decode(bytes.as_slice()).unwrap().body, Some(body));
    }
}

#[test]
fn unknown_fields_are_skipped() {
    let env = Envelope::of(Body::Credit(Credit { class: 0, bytes: 9 }));
    let mut bytes = env.encode_to_vec();
    // Field 99, varint wire type, value 1: something a newer peer might add.
    bytes.extend_from_slice(&[0x98, 0x06, 0x01]);
    assert_eq!(Envelope::decode(bytes.as_slice()).unwrap(), env);
}

#[test]
fn a_frame_says_whether_it_states_its_cursor() {
    let frame = |cursor_seq| Frame {
        cursor_seq,
        ..sample_frame()
    };
    // A cursor at zero is still a statement, and is not the same as saying nothing.
    let stated = Envelope::of(Body::Frame(frame(Some(0)))).encode_to_vec();
    let silent = Envelope::of(Body::Frame(frame(None))).encode_to_vec();
    assert_ne!(stated, silent);
    for (bytes, cursor_seq) in [(stated, Some(0)), (silent, None)] {
        let Some(Body::Frame(back)) = Envelope::decode(bytes.as_slice()).unwrap().body else {
            panic!("expected a Frame");
        };
        assert_eq!(back.cursor_seq, cursor_seq);
    }
}

fn sample_frame() -> Frame {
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

fn sample_ack() -> Ack {
    Ack {
        class: 1,
        committed_next: 35,
        backed_up_next: 33,
        check: Vec::new(),
    }
}

fn sample_rewind() -> Rewind {
    Rewind {
        class: 2,
        from_seq: 300,
        check: Vec::new(),
    }
}

fn sample_welcome() -> Welcome {
    Welcome {
        protocol_version: PROTOCOL_VERSION,
        state: DeviceState::Hold as i32,
        server_time_ms: 258,
        epoch: vec![2; 16],
        marks: vec![
            Mark {
                class: 0,
                committed_next: 40,
                backed_up_next: 30,
                chain: vec![6; 32],
            },
            Mark {
                class: 2,
                committed_next: 0,
                backed_up_next: 0,
                chain: Vec::new(),
            },
        ],
        check: Vec::new(),
        ..Default::default()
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
    assert_eq!(ack.fields_check().to_vec(), want);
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
    assert_eq!(rewind.fields_check().to_vec(), want);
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
    assert_eq!(welcome.fields_check().to_vec(), want);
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
    assert_eq!(sample_frame().fields_check().to_vec(), want);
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
    assert!(sample_frame().is_intact());
    for change in changes {
        let mut f = sample_frame();
        change(&mut f);
        assert!(!f.is_intact(), "{f:?}");
    }
}

#[test]
fn the_ack_check_covers_every_field() {
    let base = sample_ack().fields_check();
    let changes: [fn(&mut Ack); 3] = [
        |a| a.class = 0,
        |a| a.committed_next ^= 1,
        // ADV-005: the flip that raised the backup mark from 33 to 35.
        |a| a.backed_up_next = 35,
    ];
    for change in changes {
        let mut a = sample_ack();
        change(&mut a);
        assert_ne!(a.fields_check(), base);
    }
    let mut a = sample_ack();
    a.check = vec![1; 8];
    assert_eq!(a.fields_check(), base, "the check does not cover itself");
}

#[test]
fn the_rewind_check_covers_every_field() {
    let base = sample_rewind().fields_check();
    let changes: [fn(&mut Rewind); 2] = [|r| r.class = 0, |r| r.from_seq = 301];
    for change in changes {
        let mut r = sample_rewind();
        change(&mut r);
        assert_ne!(r.fields_check(), base);
    }
}

#[test]
fn the_welcome_check_covers_every_field_and_every_mark() {
    let base = sample_welcome().fields_check();
    let changes: [fn(&mut Welcome); 12] = [
        |w| w.protocol_version = 3,
        |w| w.state = DeviceState::Active as i32,
        |w| w.server_time_ms = 259,
        |w| w.epoch[15] ^= 1,
        |w| w.marks[0].class = 1,
        |w| w.marks[0].committed_next = 41,
        |w| w.marks[0].backed_up_next = 40,
        |w| w.marks[0].chain[0] ^= 0x80,
        |w| w.marks[1].committed_next = 1,
        |w| {
            w.marks.pop();
        },
        |w| w.marks.swap(0, 1),
        |w| w.protocol_versions.push(2),
    ];
    for change in changes {
        let mut w = sample_welcome();
        change(&mut w);
        assert_ne!(w.fields_check(), base);
    }
    // A byte cannot move from the epoch into a mark's chain unseen.
    let mut w = sample_welcome();
    let byte = w.epoch.pop().unwrap();
    w.marks[1].chain.push(byte);
    assert_ne!(w.fields_check(), base);
}

#[test]
fn a_message_is_intact_only_with_its_own_check() {
    assert!(!sample_ack().is_intact(), "a missing check is not intact");
    assert!(sample_ack().with_check().is_intact());
    assert!(sample_rewind().with_check().is_intact());
    assert!(sample_welcome().with_check().is_intact());
    let mut ack = sample_ack().with_check();
    ack.check[7] ^= 1;
    assert!(!ack.is_intact());
}

/// An Ack and a Rewind with the same leading fields, or a Frame, never share a check: one kind
/// turned into another by a flipped tag on the way does not pass as the other.
#[test]
fn each_kind_of_check_is_domain_separated() {
    let ack = Ack {
        class: 1,
        committed_next: 0,
        backed_up_next: 0,
        check: Vec::new(),
    };
    let rewind = Rewind {
        class: 1,
        from_seq: 0,
        check: Vec::new(),
    };
    let frame = Frame {
        class: 1,
        ..Frame::default()
    };
    let welcome = Welcome::default();
    let checks = [
        ack.fields_check(),
        rewind.fields_check(),
        frame.fields_check(),
        welcome.fields_check(),
    ];
    for (i, a) in checks.iter().enumerate() {
        for b in &checks[i + 1..] {
            assert_ne!(a, b);
        }
    }
    // A Rewind's bytes read as an Ack (envelope tag 7 flipped to 6) bring the Rewind's check
    // into the Ack's place for it, and it does not match.
    let mut bytes = Envelope::of(Body::Rewind(sample_rewind().with_check())).encode_to_vec();
    assert_eq!(bytes[0], (7 << 3) | 2);
    bytes[0] = (6 << 3) | 2;
    match Envelope::decode(bytes.as_slice()) {
        Ok(Envelope {
            body: Some(Body::Ack(a)),
        }) => assert!(!a.is_intact()),
        Ok(other) => panic!("read as {other:?}"),
        Err(_) => {}
    }
}

#[test]
fn a_frame_and_an_update_required_travel_under_their_tags() {
    let bytes = Envelope::of(Body::Frame(sample_frame())).encode_to_vec();
    assert_eq!(bytes[0], 14 << 3 | 2);
    assert_eq!(
        Envelope::decode(&bytes[..]).unwrap().body,
        Some(Body::Frame(sample_frame()))
    );
    let u = Envelope::of(Body::UpdateRequired(UpdateRequired {
        protocol_versions: vec![2],
    }));
    assert_eq!(u.encode_to_vec(), [15 << 3 | 2, 3, 0x0A, 1, 2]);
}

/// The same function of the length on both sides, or credit would be lost.
#[test]
fn a_frame_costs_its_length_and_no_less_than_the_minimum() {
    assert_eq!(MIN_FRAME_CHARGE, 4_096);
    for (len, cost) in [
        (0, 4_096),
        (300, 4_096),
        (4_096, 4_096),
        (4_097, 4_097),
        (264 << 10, 264 << 10),
    ] {
        assert_eq!(frame_charge(len), cost, "{len}");
    }
}

#[test]
fn welcome_state_reads_back_as_an_enum() {
    let w = Welcome {
        state: DeviceState::Stolen as i32,
        ..Welcome::default()
    };
    assert_eq!(w.state(), DeviceState::Stolen);
    assert_eq!(Welcome::default().state(), DeviceState::Unclaimed);
}

#[test]
fn a_signature_verifies_only_for_its_key_and_message() {
    let signer = KeySigner::from_seed([5; 32]);
    let message = auth_message(&[1; 32], &[2; 16], "ingest.example", &[3; 32]);
    let signature = signer.sign(&message);

    assert!(verify(&signer.public_key(), &message, &signature));
    assert!(!verify(
        &KeySigner::from_seed([6; 32]).public_key(),
        &message,
        &signature
    ));
    assert!(!verify(
        &signer.public_key(),
        &auth_message(&[9; 32], &[2; 16], "ingest.example", &[3; 32]),
        &signature
    ));
    assert!(!verify(
        &signer.public_key(),
        &auth_message(&[1; 32], &[2; 16], "ingest.example", &[4; 32]),
        &signature
    ));
    assert!(!verify(&signer.public_key(), &message, &signature[..63]));
}

#[test]
fn auth_message_fields_cannot_run_together() {
    let b = &[0; 32];
    assert_ne!(
        auth_message(b"ab", b"c", "d", b),
        auth_message(b"a", b"bc", "d", b)
    );
    assert_ne!(
        auth_message(b"a", b"b", "cd", b),
        auth_message(b"a", b"bc", "d", b)
    );
}

/// What a device signs, byte for byte. A server built from another copy of this code must
/// arrive at the same bytes.
#[test]
fn the_auth_message_is_frozen() {
    let message = auth_message(&[0xaa; 4], &[0xbb; 2], "host", &[0xcc; 32]);
    let expected: Vec<u8> = [
        b"serenlink-auth-v2".as_slice(),
        &[4, 0, 0, 0, 0xaa, 0xaa, 0xaa, 0xaa],
        &[2, 0, 0, 0, 0xbb, 0xbb],
        &[4, 0, 0, 0],
        b"host",
        &[32, 0, 0, 0],
        &[0xcc; 32],
    ]
    .concat();
    assert_eq!(message, expected);
}

proptest::proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(data in proptest::collection::vec(proptest::num::u8::ANY, 0..600)) {
        if let Ok(Envelope { body: Some(Body::Frame(f)) }) = Envelope::decode(&data[..]) {
            let _ = f.is_intact();
        }
    }
}
