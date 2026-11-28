#![no_main]

use freebird_common::privacy_pass::public_metadata::ExtendedTokenRequest;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if let Ok(request) = ExtendedTokenRequest::from_bytes(bytes) {
        assert_eq!(request.to_bytes(), bytes);
    }
});
