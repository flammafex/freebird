//! The key status lines, shared by the offline `issuer-key-status` command and the live
//! `key-status` control command, so that both print the same text.
use crate::key_store::{KeyRecord, KeyState};

const HOUR: u64 = 3600;

/// Provides the fields for one key in the status output, which prints times in Unix seconds and `None` as `-`.
pub struct StatusRow {
    pub state: &'static str,
    pub key_id: [u8; 32],
    pub activation: Option<u64>,
    pub issuance_end: Option<u64>,
    pub acceptance_deadline: Option<u64>,
}

pub fn public_id(id: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    id.iter()
        .flat_map(|byte| {
            [
                HEX[(byte >> 4) as usize] as char,
                HEX[(byte & 15) as usize] as char,
            ]
        })
        .collect()
}

/// Parses a key ID written as 64 hexadecimal digits, in either case.
pub fn parse_key_id(text: &str) -> Option<[u8; 32]> {
    let digits = text.as_bytes();
    if digits.len() != 64 {
        return None;
    }
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    };
    let mut id = [0; 32];
    for (index, slot) in id.iter_mut().enumerate() {
        *slot = digit(digits[index * 2])? << 4 | digit(digits[index * 2 + 1])?;
    }
    Some(id)
}

fn seconds(value: Option<u64>) -> String {
    value.map_or_else(|| "-".to_owned(), |v| v.to_string())
}

/// Renders the status listing: the current time and high-water mark, then one line per key.
pub fn render(now: u64, high_water: u64, rows: &[StatusRow]) -> String {
    let mut text = format!("now {now}\nhigh-water {high_water}\n");
    for row in rows {
        text.push_str(&format!(
            "{} {} {} {} {}\n",
            row.state,
            public_id(&row.key_id),
            seconds(row.activation),
            seconds(row.issuance_end),
            seconds(row.acceptance_deadline),
        ));
    }
    text
}

/// Converts key records to status rows, using `state` for each key's state name.
pub fn rows(
    keys: &[KeyRecord],
    state: fn(KeyState) -> &'static str,
) -> Result<Vec<StatusRow>, &'static str> {
    keys.iter()
        .map(|key| {
            Ok(StatusRow {
                state: state(key.state),
                key_id: key.key_id,
                activation: key
                    .activation_hour
                    .map(|hour| hour.checked_mul(HOUR).ok_or("key status out of range"))
                    .transpose()?,
                issuance_end: key.issuance_end,
                acceptance_deadline: key.acceptance_deadline,
            })
        })
        .collect()
}

pub fn issuer_state(state: KeyState) -> &'static str {
    match state {
        KeyState::Staged => "staged",
        KeyState::Scheduled => "scheduled",
        KeyState::Active => "active",
        KeyState::RetiredForIssuance => "retired-for-issuance",
        KeyState::Retired => "retired",
    }
}

pub fn metadata_state(state: KeyState) -> &'static str {
    match state {
        KeyState::Staged => "metadata-staged",
        KeyState::Scheduled => "metadata-scheduled",
        KeyState::Active => "metadata-active",
        KeyState::RetiredForIssuance => "metadata-retired-for-issuance",
        KeyState::Retired => "metadata-retired",
    }
}

pub fn credit_state(state: KeyState) -> &'static str {
    match state {
        KeyState::Staged => "credit-staged",
        KeyState::Scheduled => "credit-scheduled",
        KeyState::Active => "credit-active",
        KeyState::RetiredForIssuance => "credit-retired-for-issuance",
        KeyState::Retired => "credit-retired",
    }
}
