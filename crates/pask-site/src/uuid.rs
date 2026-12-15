// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Wilder Management Inc. (d/b/a Wilder Robotics) <rob@wilder-robotics.com>
// pask-site is licensed AGPL-3.0-only with a commercial exception; see
// COMMERCIAL-EXCEPTION.md in the workspace root.

//! `uuid:`-form receipt identifiers.
//!
//! [`os_uuid_v4`] draws a fresh UUIDv4-shaped value from the operating-system
//! CSPRNG. [`deterministic_uuid_v4`] remains for historical controls and tests.
//! Neither function writes the `uuid:` prefix; the producer adds it.

use sha2::{Digest, Sha256};

/// UUIDv4-shaped string derived from `input`.
///
/// Historical and test-only. Production issuance uses [`os_uuid_v4`]. This
/// function is not a fallback for a failed random draw.
pub(crate) fn deterministic_uuid_v4(input: &[u8]) -> String {
    let hash: [u8; 32] = Sha256::digest(input).into();
    let bytes: [u8; 16] = hash[..16].try_into().expect("16 bytes");
    format_uuid_v4(bytes)
}

/// Fresh UUIDv4-shaped string from the operating-system CSPRNG.
///
/// The draw is not a function of an engagement id, a sequence number, or a
/// clock. On failure the error is returned as-is. This function does not
/// substitute a digest or any other deterministic value.
pub(crate) fn os_uuid_v4() -> Result<String, rand_core::Error> {
    let mut bytes = [0u8; 16];
    rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut bytes)?;
    Ok(format_uuid_v4(bytes))
}

/// Formats 16 bytes as a lowercase UUIDv4 string (RFC 4122 §4.4).
fn format_uuid_v4(mut bytes: [u8; 16]) -> String {
    // Set version 4 in the top 4 bits of byte 6.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    // Set variant to RFC 4122 in the top 2 bits of byte 8.
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = lower_hex(&bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32],
    )
}

// Copied from pask-adapter::lower_hex to avoid coupling pask-site to
// pask-adapter for a 5-line utility.
pub(crate) fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
