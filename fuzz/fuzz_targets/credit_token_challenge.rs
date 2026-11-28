#![no_main]

use freebird_common::privacy_pass::credit::CreditTokenChallenge;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if let Ok(challenge) = CreditTokenChallenge::parse(bytes) {
        assert_eq!(challenge.serialize(), bytes);
        let digest = challenge.digest();
        assert_eq!(digest, CreditTokenChallenge::parse(bytes).unwrap().digest());
    }
});
