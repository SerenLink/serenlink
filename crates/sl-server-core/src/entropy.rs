//! Where nonces and epochs come from. The core draws them through this trait, so a test or
//! the hunt replays a scenario exactly; production supplies the operating system's random
//! source.
use sha2::{Digest, Sha256};

pub trait Entropy: Send {
    fn fill(&mut self, out: &mut [u8]);
}

/// The sequence the reference server draws its nonces and epochs from: SHA-256 of a counter
/// that starts at one, one value per 32 bytes drawn. With it the gateway sends the reference
/// server's bytes, so the two can be compared message for message. Deterministic and public:
/// never for production.
#[derive(Clone, Debug, Default)]
pub struct CounterEntropy {
    counter: u64,
}

impl CounterEntropy {
    /// A sequence whose first value is that of `counter + 1`.
    pub fn starting_at(counter: u64) -> Self {
        Self { counter }
    }
}

impl Entropy for CounterEntropy {
    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(32) {
            self.counter += 1;
            let digest = Sha256::digest(self.counter.to_le_bytes());
            chunk.copy_from_slice(&digest[..chunk.len()]);
        }
    }
}
