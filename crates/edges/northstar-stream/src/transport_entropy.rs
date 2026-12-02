//! Where a transport draws the values a client must not predict: BOSH
//! session ids and the key that hides them, and per-session delivery ids.
//! Production draws from the operating system; a test can script the values
//! to reach paths such as a session-id collision.

use rand::RngCore;
use uuid::Uuid;

pub trait TransportEntropy: Send + Sync + 'static {
    /// Fills `bytes` with unpredictable values.
    fn fill_bytes(&self, bytes: &mut [u8]);

    /// A random (version 4) UUID drawn from [`Self::fill_bytes`].
    fn uuid(&self) -> Uuid {
        let mut bytes = [0_u8; 16];
        self.fill_bytes(&mut bytes);
        uuid::Builder::from_random_bytes(bytes).into_uuid()
    }
}

/// The operating system's random number generator.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsEntropy;

impl TransportEntropy for OsEntropy {
    fn fill_bytes(&self, bytes: &mut [u8]) {
        rand::rngs::OsRng.fill_bytes(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(u8);

    impl TransportEntropy for Fixed {
        fn fill_bytes(&self, bytes: &mut [u8]) {
            bytes.fill(self.0);
        }
    }

    #[test]
    fn uuids_are_version_4_and_drawn_from_the_source() {
        let uuid = Fixed(0xff).uuid();
        assert_eq!(uuid.get_version_num(), 4);
        assert_eq!(uuid.get_variant(), uuid::Variant::RFC4122);
        assert_eq!(Fixed(0xff).uuid(), uuid);
        assert_ne!(Fixed(0).uuid(), uuid);

        let mut first = [0_u8; 32];
        let mut second = [0_u8; 32];
        OsEntropy.fill_bytes(&mut first);
        OsEntropy.fill_bytes(&mut second);
        assert_ne!(first, second);
        assert_eq!(OsEntropy.uuid().get_version_num(), 4);
    }
}
