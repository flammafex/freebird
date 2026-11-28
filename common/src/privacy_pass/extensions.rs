//! The `Extensions` structure from draft-ietf-privacypass-auth-scheme-extensions-03, Section 3.
//! It is a list of type-length-value entries carried with type `0xDA7A` requests and tokens, and
//! it is the public metadata that partially blind RSA binds into a token. This is an expired
//! Internet-Draft, so the format may change.
//!
//! Freebird uses one extension: a scope, such as `ballot:42`, under the provisional type
//! [`FREEBIRD_SCOPE`]. The draft's extension registry does not exist yet, so the number is
//! unregistered and may change.
use super::Error;

/// Freebird's provisional, unregistered extension type for a scope.
pub const FREEBIRD_SCOPE: u16 = 0xFB01;
/// A scope has 1 to 128 visible ASCII characters, matching the `Freebird-Scope` header rules.
pub const MAX_SCOPE: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extension {
    pub extension_type: u16,
    pub data: Vec<u8>,
}

/// A list of extensions in non-decreasing type order. Repeated types are allowed by the draft.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extensions(Vec<Extension>);

impl Extensions {
    /// Builds a list, requiring non-decreasing type order and lengths that fit two octets.
    pub fn new(extensions: Vec<Extension>) -> Result<Self, Error> {
        let ordered = extensions
            .windows(2)
            .all(|pair| pair[0].extension_type <= pair[1].extension_type);
        let fits = extensions.iter().all(|e| e.data.len() <= u16::MAX as usize);
        let list = Self(extensions);
        if !ordered || !fits || list.body_len() > u16::MAX as usize {
            return Err(Error);
        }
        Ok(list)
    }

    /// Builds Freebird's metadata for one scope.
    pub fn scope(scope: &[u8]) -> Result<Self, Error> {
        if !valid_scope(scope) {
            return Err(Error);
        }
        Self::new(vec![Extension {
            extension_type: FREEBIRD_SCOPE,
            data: scope.to_vec(),
        }])
    }

    /// Returns the scope if the list is exactly one valid Freebird scope extension.
    pub fn freebird_scope(&self) -> Option<&[u8]> {
        match self.0.as_slice() {
            [only] if only.extension_type == FREEBIRD_SCOPE && valid_scope(&only.data) => {
                Some(&only.data)
            }
            _ => None,
        }
    }

    pub fn entries(&self) -> &[Extension] {
        &self.0
    }

    fn body_len(&self) -> usize {
        self.0.iter().map(|e| 4 + e.data.len()).sum()
    }

    /// Serializes the list: a two-octet length, then each type, length, and value.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + self.body_len());
        out.extend_from_slice(&(self.body_len() as u16).to_be_bytes());
        for extension in &self.0 {
            out.extend_from_slice(&extension.extension_type.to_be_bytes());
            out.extend_from_slice(&(extension.data.len() as u16).to_be_bytes());
            out.extend_from_slice(&extension.data);
        }
        out
    }

    /// Parses exactly one serialized list with nothing after it.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let (list, rest) = Self::parse_prefix(bytes)?;
        if !rest.is_empty() {
            return Err(Error);
        }
        Ok(list)
    }

    /// Parses a list at the start of `bytes` and returns the remaining bytes.
    pub fn parse_prefix(bytes: &[u8]) -> Result<(Self, &[u8]), Error> {
        let length = u16::from_be_bytes(bytes.get(..2).ok_or(Error)?.try_into().map_err(|_| Error)?)
            as usize;
        let mut body = bytes.get(2..2 + length).ok_or(Error)?;
        let rest = &bytes[2 + length..];
        let mut extensions = Vec::new();
        while !body.is_empty() {
            let header = body.get(..4).ok_or(Error)?;
            let extension_type = u16::from_be_bytes([header[0], header[1]]);
            let size = u16::from_be_bytes([header[2], header[3]]) as usize;
            let data = body.get(4..4 + size).ok_or(Error)?;
            extensions.push(Extension {
                extension_type,
                data: data.to_vec(),
            });
            body = &body[4 + size..];
        }
        Ok((Self::new(extensions)?, rest))
    }
}

/// Accepts 1 to 128 visible ASCII characters.
pub fn valid_scope(scope: &[u8]) -> bool {
    (1..=MAX_SCOPE).contains(&scope.len()) && scope.iter().all(|b| (0x21..=0x7e).contains(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn scope_lists_round_trip_and_are_recognized() {
        let list = Extensions::scope(b"ballot:42").unwrap();
        let bytes = list.serialize();
        assert_eq!(
            bytes,
            [&[0, 13, 0xFB, 0x01, 0, 9][..], b"ballot:42"].concat()
        );
        assert_eq!(Extensions::parse(&bytes).unwrap(), list);
        assert_eq!(list.freebird_scope(), Some(&b"ballot:42"[..]));
        // An empty list and lists with other or extra entries carry no Freebird scope.
        let empty = Extensions::new(vec![]).unwrap();
        assert_eq!(empty.serialize(), vec![0, 0]);
        assert_eq!(empty.freebird_scope(), None);
        let two = Extensions::new(vec![
            Extension {
                extension_type: 0x0001,
                data: vec![0; 16],
            },
            Extension {
                extension_type: FREEBIRD_SCOPE,
                data: b"x".to_vec(),
            },
        ])
        .unwrap();
        assert_eq!(two.freebird_scope(), None);
        assert_eq!(Extensions::parse(&two.serialize()).unwrap(), two);
    }

    #[test]
    fn malformed_lists_and_scopes_are_refused() {
        for scope in [&b""[..], b"has space", &[b'a'; 129], b"tab\t"] {
            assert!(Extensions::scope(scope).is_err());
        }
        // Types out of order, truncated entries, trailing bytes, and a short length prefix.
        assert!(Extensions::new(vec![
            Extension {
                extension_type: 2,
                data: vec![]
            },
            Extension {
                extension_type: 1,
                data: vec![]
            },
        ])
        .is_err());
        let good = Extensions::scope(b"pool:7").unwrap().serialize();
        let mut trailing = good.clone();
        trailing.push(0);
        let mut short = good.clone();
        short[1] -= 1;
        for bad in [
            vec![],
            vec![0],
            good[..good.len() - 1].to_vec(),
            trailing,
            short,
        ] {
            assert!(Extensions::parse(&bad).is_err(), "{bad:?}");
        }
        // A scope entry with an invalid value is not a Freebird scope.
        let invalid = Extensions::new(vec![Extension {
            extension_type: FREEBIRD_SCOPE,
            data: b"a b".to_vec(),
        }])
        .unwrap();
        assert_eq!(invalid.freebird_scope(), None);
    }

    proptest! {
        #[test]
        fn parsing_arbitrary_bytes_never_panics(input in proptest::collection::vec(any::<u8>(), 0..=512)) {
            if let Ok(list) = Extensions::parse(&input) {
                prop_assert_eq!(list.serialize(), input);
            }
        }
    }
}
