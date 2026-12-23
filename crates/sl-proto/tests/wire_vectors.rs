//! The committed protocol 2 messages (spec 5.1). `SL_REGEN_VECTORS=1` rewrites them after an
//! intended change; the diff is then part of the review.
use std::path::PathBuf;

use prost::Message;
use sl_proto::wire::*;

fn vectors() -> Vec<(&'static str, Body)> {
    let mut welcome = Welcome {
        protocol_version: 2,
        state: DeviceState::Active as i32,
        server_time_ms: 1_796_000_000_000,
        epoch: vec![0xE0; 16],
        marks: vec![Mark {
            class: 1,
            committed_next: 300,
            backed_up_next: 200,
            chain: vec![0xC1; 32],
        }],
        check: vec![],
        protocol_versions: vec![2],
    };
    welcome.check = welcome.check_v2().to_vec();
    let mut ack = Ack {
        class: 1,
        committed_next: 300,
        backed_up_next: 200,
        check: vec![],
    };
    ack.check = ack.check_v2().to_vec();
    let mut rewind = Rewind {
        class: 2,
        from_seq: 77,
        check: vec![],
    };
    rewind.check = rewind.check_v2().to_vec();
    vec![
        (
            "floor-hello",
            Body::Hello(Hello {
                protocol_versions: vec![2, 3],
                device_id: vec![0xD0; 16],
                epoch: vec![0xE0; 16],
                cursors: vec![Cursor {
                    class: 1,
                    first_retained_seq: 100,
                    next_seq: 400,
                }],
                firmware_version: 5,
                config_version: 6,
                table_version: 7,
                trust_version: 8,
                hardware_id: "sl-test".into(),
                capabilities: Some(Capabilities {
                    compressions: vec![0, 1],
                    block_versions: vec![2],
                }),
            }),
        ),
        (
            "floor-challenge",
            Body::Challenge(Challenge {
                nonce: vec![0xA1; 32],
                identity_cert: vec![0xA2; 5],
                identity_sig: vec![0xA3; 64],
            }),
        ),
        (
            "floor-auth",
            Body::Auth(Auth {
                signature: vec![0xB1; 64],
            }),
        ),
        (
            "floor-offer",
            Body::Offer(Offer {
                signed: vec![vec![1, 2], vec![3]],
                ..Default::default()
            }),
        ),
        (
            "floor-fetch",
            Body::Fetch(Fetch {
                kind: 3,
                version: 9,
                offset: 16_384,
            }),
        ),
        (
            "floor-chunk",
            Body::Chunk(Chunk {
                kind: 3,
                version: 9,
                offset: 16_384,
                bytes: vec![9; 4],
            }),
        ),
        (
            "floor-report",
            Body::Report(Report {
                kind: 3,
                version: 9,
                outcome: 2,
                reason: 10,
            }),
        ),
        (
            "floor-update-required",
            Body::UpdateRequired(UpdateRequired {
                protocol_versions: vec![3, 4],
            }),
        ),
        ("welcome", Body::Welcome(welcome)),
        ("ack", Body::Ack(ack)),
        ("rewind", Body::Rewind(rewind)),
        (
            "credit",
            Body::Credit(Credit {
                class: 1,
                bytes: 65_536,
            }),
        ),
        ("resync", Body::Resync(Resync {})),
        (
            "frame",
            Body::Frame(
                Frame {
                    class: 1,
                    first_seq: 300,
                    end_seq: 312,
                    // A jump: the cursor stood below the frame's first record.
                    cursor_seq: Some(288),
                    chain_after: vec![0xC2; 32],
                    frame: vec![0xF0; 7],
                    check: vec![],
                }
                .with_check(),
            ),
        ),
    ]
}

#[test]
fn every_message_has_its_committed_bytes() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/wire");
    let regen = std::env::var("SL_REGEN_VECTORS").as_deref() == Ok("1");
    for (name, body) in vectors() {
        let bytes = Envelope::of(body.clone()).encode_to_vec();
        let path = dir.join(format!("{name}.bin"));
        if regen {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&path, &bytes).unwrap();
        }
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "{name}");
        assert_eq!(
            Envelope::decode(&bytes[..]).unwrap().body,
            Some(body),
            "{name}"
        );
    }
}

/// A device must be able to read a message a later server has added a field to, whether the
/// field stands beside the message in its envelope or inside the message itself.
#[test]
fn an_unknown_field_is_skipped() {
    const UNKNOWN: [u8; 3] = [0xF8, 0x07, 1]; // tag 127, varint 1
    for (name, body) in vectors() {
        let bytes = Envelope::of(body.clone()).encode_to_vec();
        let beside = [&bytes[..], &UNKNOWN].concat();

        // One key byte, as every body's tag is below 16, then the message after its length.
        let mut message = &bytes[1..];
        let len = prost::decode_length_delimiter(&mut message).unwrap();
        assert_eq!(message.len(), len, "{name}");
        let mut inside = vec![bytes[0]];
        prost::encode_length_delimiter(len + UNKNOWN.len(), &mut inside).unwrap();
        inside.extend_from_slice(message);
        inside.extend_from_slice(&UNKNOWN);

        for longer in [beside, inside] {
            assert_eq!(
                Envelope::decode(&longer[..]).unwrap().body,
                Some(body.clone()),
                "{name}"
            );
        }
    }
}
