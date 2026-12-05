// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Wilder Management Inc. (d/b/a Wilder Robotics) <rob@wilder-robotics.com>
// pask-wire is licensed Apache-2.0. No commercial agreement is required to use,
// modify or redistribute it; see LICENSING.md in the workspace root.

//! Explicit COSE tag-18 transmission form.
//!
//! [`crate::produce_ed25519`] and the `produce` command emit an untagged
//! `COSE_Sign1` array. That encoding is local producer output. Profile
//! transmission uses exactly one CBOR tag 18 (RFC 9052) around the same
//! array. Untagged output requires conversion with [`wrap_cose_sign1_tag18`]
//! before profile transmission.
//!
//! The wrapper keeps the original inner encoding. It does not reserialize
//! protected-header, payload, or signature contents, and it does not remove
//! unprotected-header attachments. It does not submit bytes, select a media
//! type, or choose a signature algorithm.

use alloc::vec::Vec;

use coset::cbor::Value;

use crate::{Error, Result};

/// CBOR tag number for `COSE_Sign1` (RFC 9052 Section 4.2).
const COSE_SIGN1_TAG: u64 = 18;

/// Shortest definite-length encoding of tag 18: major type 6, argument 18.
const TAG18_PREFIX: u8 = 0xd2;

/// Returns the profile transmission form of one attached-payload `COSE_Sign1`.
///
/// An untagged four-element array is returned with exactly one tag-18 prefix
/// (`0xd2`) in front of the original bytes. Those inner bytes are not parsed
/// and rewritten. An input that already has exactly one tag 18 around that
/// shape is returned unchanged, including a longer tag-argument encoding.
///
/// The following inputs fail with [`Error::Cose`]: a tag other than 18, a
/// nested tag, trailing bytes after one CBOR item, a null (detached) payload,
/// and any other outer shape.
///
/// This function does not verify a signature. Local untagged producer output
/// is not the profile transmission form; convert it here before transmission.
///
/// # Errors
///
/// Returns [`Error::Cose`] when the bytes are not one complete attached
/// `COSE_Sign1` array, with or without a single tag 18.
pub fn wrap_cose_sign1_tag18(encoded: &[u8]) -> Result<Vec<u8>> {
    let mut cursor = encoded;
    let value: Value = coset::cbor::de::from_reader(&mut cursor)
        .map_err(|_| Error::Cose("failed to parse COSE_Sign1 CBOR"))?;
    if !cursor.is_empty() {
        return Err(Error::Cose("trailing bytes after COSE_Sign1"));
    }

    match value {
        Value::Tag(tag, inner) => {
            if tag != COSE_SIGN1_TAG {
                return Err(Error::Cose(
                    "unsupported tag wrapper; only tag 18 is accepted",
                ));
            }
            if matches!(inner.as_ref(), Value::Tag(_, _)) {
                return Err(Error::Cose(
                    "nested tag wrapper is not a single tag-18 COSE_Sign1",
                ));
            }
            validate_attached_sign1(inner.as_ref())?;
            Ok(encoded.to_vec())
        }
        Value::Array(_) => {
            validate_attached_sign1(&value)?;
            let mut tagged = Vec::with_capacity(encoded.len().saturating_add(1));
            tagged.push(TAG18_PREFIX);
            tagged.extend_from_slice(encoded);
            Ok(tagged)
        }
        _ => Err(Error::Cose(
            "COSE_Sign1 must be an array or a single tag-18 wrapper",
        )),
    }
}

/// Checks the four-element attached-payload shape without rewriting it.
fn validate_attached_sign1(value: &Value) -> Result<()> {
    let Value::Array(items) = value else {
        return Err(Error::Cose("COSE_Sign1 must be an array"));
    };
    if items.len() != 4 {
        return Err(Error::Cose("COSE_Sign1 must have exactly 4 elements"));
    }
    if !matches!(items[0], Value::Bytes(_)) {
        return Err(Error::Cose("protected header must be a byte string"));
    }
    if !matches!(items[1], Value::Map(_)) {
        return Err(Error::Cose("unprotected header must be a map"));
    }
    match &items[2] {
        Value::Bytes(_) => {}
        Value::Null => {
            return Err(Error::Cose(
                "detached payload (null) is not permitted; payload must be present as a byte string",
            ));
        }
        _ => return Err(Error::Cose("payload must be a byte string")),
    }
    if !matches!(items[3], Value::Bytes(_)) {
        return Err(Error::Cose("signature must be a byte string"));
    }
    Ok(())
}
