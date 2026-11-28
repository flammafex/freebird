#![no_main]

use freebird_crypto::public_metadata::MetadataPublicKey;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if let Ok(key) = MetadataPublicKey::from_spki(bytes) {
        assert_eq!(key.to_spki(), bytes);
    }
});
