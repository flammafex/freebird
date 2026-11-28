#![no_main]

use freebird_common::privacy_pass::{
    build_authorization_header, build_metadata_authorization_header, parse_presented_token,
    PresentedToken,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    // Skip invalid UTF-8 because the header parser accepts strings.
    if let Ok(header) = std::str::from_utf8(bytes) {
        if let Ok(presented) = parse_presented_token(header) {
            let canonical = match &presented {
                PresentedToken::Blind(token) => build_authorization_header(token),
                PresentedToken::Metadata(token, extensions) => {
                    build_metadata_authorization_header(token, extensions)
                }
            };
            assert_eq!(parse_presented_token(&canonical).unwrap(), presented);
        }
    }
});
