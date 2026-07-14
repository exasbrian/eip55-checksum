//! EIP-55 mixed-case checksum encoding.
//!
//! The casing comes from the Keccak-256 hash of the lowercase hex address
//! body: nibble `i` of the digest decides the case of hex letter `i`.

use crate::keccak::{keccak256, to_hex};

#[derive(Debug, PartialEq, Eq)]
pub enum AddressError {
    Empty,
    BadLength(usize),
    BadCharacter(char),
}

impl std::fmt::Display for AddressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AddressError::Empty => write!(f, "address is empty"),
            AddressError::BadLength(len) => {
                write!(f, "address body must be 40 hex characters, got {}", len)
            }
            AddressError::BadCharacter(ch) => write!(f, "invalid hex character: {:?}", ch),
        }
    }
}

impl std::error::Error for AddressError {}

fn strip_prefix(input: &str) -> &str {
    input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
        .unwrap_or(input)
}

/// Trim, drop an optional `0x` prefix and return the lowercase 40-char body.
pub fn normalize(input: &str) -> Result<String, AddressError> {
    let trimmed = input.trim();
    let body = strip_prefix(trimmed);
    if body.is_empty() {
        return Err(AddressError::Empty);
    }
    if body.len() != 40 {
        return Err(AddressError::BadLength(body.len()));
    }
    let mut lower = String::with_capacity(40);
    for ch in body.chars() {
        if !ch.is_ascii_hexdigit() {
            return Err(AddressError::BadCharacter(ch));
        }
        lower.push(ch.to_ascii_lowercase());
    }
    Ok(lower)
}

/// Render the address with EIP-55 casing and a `0x` prefix.
pub fn checksum(input: &str) -> Result<String, AddressError> {
    let lower = normalize(input)?;
    let hash = to_hex(&keccak256(lower.as_bytes()));
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (index, ch) in lower.chars().enumerate() {
        let nibble = hash.as_bytes()[index] as char;
        let value = nibble.to_digit(16).expect("digest is hex");
        if value >= 8 {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// Report whether the input already carries the correct mixed casing.
pub fn verify(input: &str) -> Result<bool, AddressError> {
    let expected = checksum(input)?;
    let trimmed = input.trim();
    let body = strip_prefix(trimmed);
    Ok(expected[2..] == *body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: [(&str, &str); 4] = [
        (
            "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        ),
        (
            "0xfb6916095ca1df60bb79ce92ce3ea74c37c5d359",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        ),
        (
            "0xdbf03b407c01e7cd3cbea99509d93f8dddc8c6fb",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        ),
        (
            "0xd1220a0cf47c7b9be7a2e6ba89f429762e7b9adb",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ),
    ];

    #[test]
    fn matches_the_eip55_vectors() {
        for (input, expected) in VECTORS {
            assert_eq!(checksum(input).unwrap(), expected);
        }
    }

    #[test]
    fn accepts_an_uppercase_prefix() {
        let upper = "0XFB6916095CA1DF60BB79CE92CE3EA74C37C5D359";
        assert_eq!(checksum(upper).unwrap(), VECTORS[1].1);
    }

    #[test]
    fn rejects_wrong_lengths() {
        assert_eq!(normalize("0x1234"), Err(AddressError::BadLength(4)));
    }

    #[test]
    fn rejects_non_hex_characters() {
        let bad = "0xfb6916095ca1df60bb79ce92ce3ea74c37c5d35z";
        assert_eq!(normalize(bad), Err(AddressError::BadCharacter('z')));
    }

    #[test]
    fn verify_flags_lowercase_input() {
        assert!(!verify(VECTORS[1].0).unwrap());
        assert!(verify(VECTORS[1].1).unwrap());
    }
}
