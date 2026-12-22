use sha2::{Digest, Sha256};
use sl_server_core::entropy::{CounterEntropy, Entropy};

#[test]
fn the_counter_draws_the_reference_servers_sequence() {
    // RefServer: a nonce is SHA-256 of the next counter value, an epoch its first 16 bytes.
    let mut entropy = CounterEntropy::default();
    let mut nonce = [0u8; 32];
    entropy.fill(&mut nonce);
    assert_eq!(
        nonce.as_slice(),
        Sha256::digest(1u64.to_le_bytes()).as_slice()
    );
    let mut epoch = [0u8; 16];
    entropy.fill(&mut epoch);
    assert_eq!(epoch.as_slice(), &Sha256::digest(2u64.to_le_bytes())[..16]);
}

#[test]
fn a_long_draw_takes_one_value_per_32_bytes() {
    let mut entropy = CounterEntropy::default();
    let mut long = [0u8; 40];
    entropy.fill(&mut long);
    assert_eq!(&long[..32], Sha256::digest(1u64.to_le_bytes()).as_slice());
    assert_eq!(&long[32..], &Sha256::digest(2u64.to_le_bytes())[..8]);
    let mut next = [0u8; 32];
    entropy.fill(&mut next);
    assert_eq!(
        next.as_slice(),
        Sha256::digest(3u64.to_le_bytes()).as_slice()
    );
}

#[test]
fn starting_at_skips_ahead() {
    let mut entropy = CounterEntropy::starting_at(5);
    let mut out = [0u8; 32];
    entropy.fill(&mut out);
    assert_eq!(
        out.as_slice(),
        Sha256::digest(6u64.to_le_bytes()).as_slice()
    );
}
