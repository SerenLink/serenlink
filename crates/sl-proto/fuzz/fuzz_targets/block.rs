#![no_main]
use libfuzzer_sys::fuzz_target;
use sl_proto::v2::block::Block;

fuzz_target!(|data: &[u8]| {
    if let Ok(b) = Block::decode_bounded(data, 100_000) {
        // Whatever decodes must re-encode to something that decodes to the same block.
        let mut again = Vec::new();
        b.encode(&mut again);
        let back = Block::decode_bounded(&again, u32::MAX).expect("re-encoded block decodes");
        assert_eq!(back.record_count(), b.record_count());
    }
});
