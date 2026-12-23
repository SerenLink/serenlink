use prost::Message;
use sl_proto::artifact::{ArtifactKind, Outcome, Reason};
use sl_proto::v2::manifest::max_body;
use sl_proto::v2::trust::MAX_TRUST_STORE_BYTES;
use sl_proto::wire::{Body, Chunk, Envelope, Fetch, Offer, Report};

#[test]
fn a_kind_accepts_the_largest_body_its_format_allows() {
    let max = ArtifactKind::ALL.map(ArtifactKind::max_size);
    let trust = MAX_TRUST_STORE_BYTES as u64;
    assert_eq!(max, [64 * 1024, 1024 * 1024, 16 * 1024 * 1024, trust]);
    assert_eq!(max, ArtifactKind::ALL.map(max_body));
}

#[test]
fn messages_round_trip() {
    let bodies = [
        Body::Offer(Offer {
            signed: vec![vec![1; 40], vec![2; 50]],
        }),
        Body::Fetch(Fetch {
            kind: 3,
            version: 4,
            offset: 16384,
        }),
        Body::Chunk(Chunk {
            kind: 3,
            version: 4,
            offset: 16384,
            bytes: vec![1, 2, 3],
        }),
        Body::Report(Report {
            kind: 3,
            version: 4,
            outcome: Outcome::Failed as u32,
            reason: Reason::Hash as u32,
        }),
    ];
    for body in bodies {
        let env = Envelope::of(body);
        assert_eq!(
            Envelope::decode(env.encode_to_vec().as_slice()).unwrap(),
            env
        );
    }
}

/// An `Offer` as a format 1 server sent it: its manifests at tag 1, which is retired.
#[derive(Clone, PartialEq, prost::Message)]
struct OldOffer {
    #[prost(bytes = "vec", repeated, tag = "1")]
    manifests: Vec<Vec<u8>>,
}

#[test]
fn a_format_1_manifest_in_an_offer_is_skipped() {
    let old = OldOffer {
        manifests: vec![vec![8, 2]],
    };
    let offer = Offer::decode(old.encode_to_vec().as_slice()).unwrap();
    assert_eq!(offer, Offer::default());
}

#[derive(Clone, PartialEq, prost::Message)]
struct OldEnvelope {
    #[prost(oneof = "OldBody", tags = "1")]
    body: Option<OldBody>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
enum OldBody {
    #[prost(message, tag = "1")]
    Hello(sl_proto::wire::Hello),
}

#[test]
fn an_old_peer_skips_the_new_bodies() {
    let bytes = Envelope::of(Body::Offer(Offer {
        signed: vec![vec![1; 40]],
    }))
    .encode_to_vec();
    assert_eq!(OldEnvelope::decode(bytes.as_slice()).unwrap().body, None);
}
