// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Wilder Management Inc. (d/b/a Wilder Robotics) <rob@wilder-robotics.com>
// pask-wire is licensed Apache-2.0. No commercial agreement is required to use,
// modify or redistribute it; see LICENSING.md in the workspace root.

use alloc::{borrow::ToOwned, string::ToString, vec::Vec};
use coset::{
    Algorithm, AsCborValue, CborSerializable, ContentType, CoseSign1, CoseSign1Builder,
    HeaderBuilder, Label, cbor::Value, iana,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::{
    Error, Payload, Result,
    cwt::{CWT_CLAIMS_LABEL, CwtClaims},
    payload::{SPEC_VERSION, SPEC_VERSION_06, SPEC_VERSION_07},
};

/// Required protected content type for the profile.
pub const CONTENT_TYPE: &str = "application/pser+json; profile=wilder.pser/0.5";

/// Content type for the 0.6 profile version.
pub const CONTENT_TYPE_06: &str = "application/pser+json; profile=wilder.pser/0.6";
/// Proposed local 0.7 content type.
pub const CONTENT_TYPE_07: &str = "application/pser+json; profile=wilder.pser/0.7";

/// Returns the required protected content type for the given profile version.
///
/// Returns `None` for unsupported versions. Used by both the producer and the
/// verifier so that version selection is one mapping, not two independent
/// checks that can disagree.
fn content_type_for_spec(spec: &str) -> Option<&'static str> {
    match spec {
        SPEC_VERSION => Some(CONTENT_TYPE),
        SPEC_VERSION_06 => Some(CONTENT_TYPE_06),
        SPEC_VERSION_07 => Some(CONTENT_TYPE_07),
        _ => None,
    }
}

/// Produces an attached-payload `COSE_Sign1` statement using Ed25519.
///
/// # Errors
///
/// Returns an error if payload or envelope serialization fails, if the issuer
/// is empty, or, for proposed 0.7, if the issuer is not an absolute URI.
pub fn produce_ed25519(payload: &Payload, issuer: &str, key: &SigningKey) -> Result<Vec<u8>> {
    produce(payload, issuer, iana::Algorithm::EdDSA, |data| {
        key.sign(data).to_bytes().to_vec()
    })
}

/// Parses and verifies an Ed25519 `COSE_Sign1` statement and its PSER payload.
///
/// # Errors
///
/// Returns an error for malformed envelopes, invalid headers or payloads, or a bad signature.
///
/// Proposed 0.7 also rejects a `teeClass` outside the six-value set and an
/// issuer that is not an absolute URI. Those checks do not apply to 0.5 or 0.6.
pub fn verify_ed25519(statement: &[u8], key: &VerifyingKey) -> Result<Payload> {
    verify(statement, iana::Algorithm::EdDSA, |signature, data| {
        let signature = Signature::from_slice(signature).map_err(|_| Error::Signature)?;
        key.verify(data, &signature).map_err(|_| Error::Signature)
    })
}

/// Produces an attached-payload `COSE_Sign1` statement using ES256.
///
/// # Errors
///
/// Returns an error if payload or envelope serialization fails, if the issuer
/// is empty, or, for proposed 0.7, if the issuer is not an absolute URI.
#[cfg(feature = "es256")]
pub fn produce_es256(
    payload: &Payload,
    issuer: &str,
    key: &p256::ecdsa::SigningKey,
) -> Result<Vec<u8>> {
    use p256::ecdsa::signature::Signer as _;

    produce(payload, issuer, iana::Algorithm::ES256, |data| {
        let signature: p256::ecdsa::Signature = key.sign(data);
        signature.to_bytes().to_vec()
    })
}

/// Parses and verifies an ES256 `COSE_Sign1` statement and its PSER payload.
///
/// # Errors
///
/// Returns an error for malformed envelopes, invalid headers or payloads, or a bad signature.
///
/// Proposed 0.7 also rejects a `teeClass` outside the six-value set and an
/// issuer that is not an absolute URI. Those checks do not apply to 0.5 or 0.6.
#[cfg(feature = "es256")]
pub fn verify_es256(statement: &[u8], key: &p256::ecdsa::VerifyingKey) -> Result<Payload> {
    use p256::ecdsa::signature::Verifier as _;

    verify(statement, iana::Algorithm::ES256, |signature, data| {
        let signature =
            p256::ecdsa::Signature::from_slice(signature).map_err(|_| Error::Signature)?;
        key.verify(data, &signature).map_err(|_| Error::Signature)
    })
}

fn produce<F>(
    payload: &Payload,
    issuer: &str,
    algorithm: iana::Algorithm,
    signer: F,
) -> Result<Vec<u8>>
where
    F: FnOnce(&[u8]) -> Vec<u8>,
{
    // 0.5 and 0.6 require nonempty issuer text. Proposed 0.7 additionally
    // requires an RFC 3986 absolute-URI. The original text is stored unchanged.
    if payload.spec() == SPEC_VERSION_07 {
        if !is_absolute_uri(issuer) {
            return Err(Error::Header("0.7 CWT iss must be an absolute URI"));
        }
    } else if issuer.is_empty() {
        return Err(Error::Header("CWT iss must not be empty"));
    }
    let claims = CwtClaims {
        issuer: issuer.to_owned(),
        subject: payload.site_id().as_bytes().to_vec(),
    };
    // Select the protected content type from the payload's profile version.
    // The producer and verifier share one mapping via content_type_for_spec,
    // so a 0.6 payload always gets a 0.6 header and a 0.5 payload always gets
    // a 0.5 header.
    let ct = content_type_for_spec(payload.spec())
        .ok_or(Error::Validation("unsupported spec version for production"))?;
    let protected = HeaderBuilder::new()
        .algorithm(algorithm)
        .content_type(ct.to_owned())
        .value(
            CWT_CLAIMS_LABEL,
            claims.to_value(payload.spec() == SPEC_VERSION_07),
        )
        .build();
    let statement = CoseSign1Builder::new()
        .protected(protected)
        .payload(payload.to_jcs()?)
        .create_signature(&[], signer)
        .build();
    statement
        .to_vec()
        .map_err(|_| Error::Cose("failed to serialize COSE_Sign1"))
}

fn verify<F>(statement: &[u8], expected_algorithm: iana::Algorithm, verifier: F) -> Result<Payload>
where
    F: FnOnce(&[u8], &[u8]) -> Result<()>,
{
    let statement = parse_statement(statement)?;
    let payload_bytes = statement
        .payload
        .as_deref()
        .ok_or(Error::Cose("detached payloads are not permitted"))?;
    let payload = Payload::parse_canonical(payload_bytes)?;
    validate_headers(&statement, expected_algorithm, &payload)?;
    statement
        .verify_signature(&[], |signature, data| verifier(signature, data))
        .map_err(|_| Error::Signature)?;
    Ok(payload)
}

/// Read-only view of the Ed25519 header rules for one already validated payload.
///
/// Additive accessor for the composed 0.7 report in
/// [`crate::pser_verification`]. It calls the same `parse_statement` and
/// `validate_headers` that [`verify_ed25519`] calls, on the same presented
/// bytes, and checks no signature. It changes neither function and writes
/// nothing. A passing result is the header predicate only.
pub(crate) fn check_ed25519_profile_headers(statement: &[u8], payload: &Payload) -> Result<()> {
    let statement = parse_statement(statement)?;
    validate_headers(&statement, iana::Algorithm::EdDSA, payload)
}

/// COSE header label for content type.
const COSE_LABEL_CONTENT_TYPE: i64 = 3;

/// Parses a `COSE_Sign1` from CBOR bytes.
/// Accepts the transmitted tag-18 form and, separately, legacy untagged local
/// producer output. Other tags and nested wrappers are rejected.
///
/// The content type is read structurally from COSE header label 3 in the
/// protected header map, not from a raw byte search of the header bytes.
///
/// The `coset` crate (0.4.x) enforces that content type text strings contain
/// exactly one '/' (the MIME type separator). The Pask content type includes
/// a profile parameter with a second '/' (e.g., "wilder.pser/0.5"), which
/// fails this check. To work around this, the protected header is parsed
/// separately as a CBOR map to locate the content type at label 3. If the
/// content type is found there and is a supported type, a temporary parsing
/// copy is created where only the label-3 value has the second '/' replaced
/// with '-' so `coset` can parse the structure. The original bytes are
/// preserved for signature verification via `protected.original_data`, and
/// the content type is normalized back to its canonical form after parsing.
///
/// A profile string appearing in another protected header field (not label 3)
/// is not treated as a content type and is not modified by the compatibility
/// adaptation. The patch is applied to the structurally identified label-3
/// value only, never to a substring found by searching the whole header.
#[allow(clippy::collapsible_if)]
fn parse_statement(mut encoded: &[u8]) -> Result<CoseSign1> {
    let mut value: Value = coset::cbor::de::from_reader(&mut encoded)
        .map_err(|_| Error::Cose("failed to parse COSE_Sign1 CBOR"))?;
    if !encoded.is_empty() {
        return Err(Error::Cose("trailing bytes after COSE_Sign1"));
    }
    value = match value {
        Value::Tag(18, inner) => *inner,
        other => other,
    };

    let Value::Array(items) = &mut value else {
        return Err(Error::Cose("COSE_Sign1 must be an array"));
    };
    let Some(Value::Bytes(protected_original)) = items.first() else {
        return Err(Error::Cose("COSE_Sign1 protected header must be bytes"));
    };
    let protected_original = protected_original.clone();

    // Structurally parse the protected header as a CBOR map to locate the
    // content type at COSE label 3. This is not a raw byte search: we
    // deserialize the protected header and look at the actual header field.
    // Trailing data after the map is rejected.
    let mut protected_reader = &protected_original[..];
    let protected_map: Value = coset::cbor::de::from_reader(&mut protected_reader)
        .map_err(|_| Error::Cose("protected header is not valid CBOR"))?;
    if !protected_reader.is_empty() {
        return Err(Error::Cose("trailing data in protected header"));
    }

    let mut ct_needs_compat = false;
    let mut ct_normalized: Option<&'static str> = None;
    let mut ct_label_count = 0;
    let mut ct_wrong_type = false;

    if let Value::Map(entries) = &protected_map {
        for (label, val) in entries {
            if let Value::Integer(label_int) = label {
                if i128::from(*label_int) == COSE_LABEL_CONTENT_TYPE as i128 {
                    ct_label_count += 1;
                    match val {
                        Value::Text(ct_str) => {
                            if ct_str == CONTENT_TYPE {
                                ct_needs_compat = true;
                                ct_normalized = Some(CONTENT_TYPE);
                            } else if ct_str == CONTENT_TYPE_06 {
                                ct_needs_compat = true;
                                ct_normalized = Some(CONTENT_TYPE_06);
                            } else if ct_str == CONTENT_TYPE_07 {
                                ct_needs_compat = true;
                                ct_normalized = Some(CONTENT_TYPE_07);
                            }
                            // Other text values at label 3 are not patched.
                            // coset may accept or reject them; validate_headers
                            // will reject them as unsupported.
                        }
                        _ => {
                            ct_wrong_type = true;
                        }
                    }
                }
            }
        }
    }

    if ct_label_count > 1 {
        return Err(Error::Header("duplicate content_type in protected header"));
    }
    if ct_wrong_type {
        return Err(Error::Header("content_type must be a text string"));
    }

    // If the content type at label 3 is a supported type with two slashes,
    // create a temporary parsing copy where only the label-3 value is patched
    // (second '/' replaced with '-') so coset can parse the structure.
    // The original bytes are preserved for signature verification.
    // This modifies the structurally identified label-3 value only, never a
    // substring found by searching the whole header.
    if ct_needs_compat {
        let ct = ct_normalized.expect("checked above");
        let slash_pos = ct
            .rfind('/')
            .expect("content type contains a profile version separator");

        // Clone the protected header map and patch only the label-3 value.
        let mut patched_map = protected_map.clone();
        if let Value::Map(entries) = &mut patched_map {
            for (label, val) in entries.iter_mut() {
                if let Value::Integer(label_int) = label {
                    if i128::from(*label_int) == COSE_LABEL_CONTENT_TYPE as i128 {
                        if let Value::Text(ct_str) = val {
                            if ct_str == ct {
                                ct_str.replace_range(slash_pos..=slash_pos, "-");
                            }
                        }
                    }
                }
            }
        }

        // Serialize the patched map and replace the protected header bytes
        // in the outer COSE_Sign1 array. Only the label-3 value was changed;
        // all other fields preserve their original encoding.
        let mut patched_bytes = Vec::new();
        coset::cbor::ser::into_writer(&patched_map, &mut patched_bytes)
            .map_err(|_| Error::Cose("failed to serialize patched protected header"))?;

        if let Value::Array(items) = &mut value {
            if let Some(Value::Bytes(protected)) = items.first_mut() {
                *protected = patched_bytes;
            }
        }
    }

    let mut statement = CoseSign1::from_cbor_value(value)
        .map_err(|_| Error::Cose("failed to parse COSE_Sign1 structure"))?;

    // Restore the original protected header bytes for signature verification
    // and normalize the content type to its canonical form (with '/').
    if ct_needs_compat {
        let ct = ct_normalized.expect("checked above");
        statement.protected.original_data = Some(protected_original);
        statement.protected.header.content_type = Some(ContentType::Text(ct.to_owned()));
    }

    Ok(statement)
}

/// RFC 3986 `absolute-URI`: a URI with a scheme and without a fragment.
///
/// Parsing accepts or rejects the text. It does not rewrite it.
fn is_absolute_uri(text: &str) -> bool {
    fluent_uri::Uri::parse(text).is_ok_and(|uri| uri.fragment().is_none())
}

fn validate_headers(
    statement: &CoseSign1,
    expected_algorithm: iana::Algorithm,
    payload: &Payload,
) -> Result<()> {
    let header = &statement.protected.header;
    if header.alg != Some(Algorithm::Assigned(expected_algorithm)) {
        return Err(Error::Header("unexpected or missing signing algorithm"));
    }
    // Require exact agreement between the payload's profile version and the
    // protected content type. A 0.6 payload must carry a 0.6 header, and a
    // 0.5 payload must carry a 0.5 header. The verifier does not accept a
    // mismatch even when both versions are individually supported.
    let expected_ct = content_type_for_spec(payload.spec())
        .ok_or(Error::Validation("unsupported spec version"))?;
    if header.content_type != Some(ContentType::Text(expected_ct.to_string())) {
        return Err(Error::Header(
            "protected content_type does not match payload spec version",
        ));
    }
    let mut claim_values = header
        .rest
        .iter()
        .filter_map(|(label, value)| (label == &Label::Int(CWT_CLAIMS_LABEL)).then_some(value));
    let claims = claim_values
        .next()
        .ok_or(Error::Header("CWT_Claims is missing"))?;
    if claim_values.next().is_some() {
        return Err(Error::Header("CWT_Claims is duplicated"));
    }
    let claims = CwtClaims::from_value(claims, payload.spec() == SPEC_VERSION_07)?;
    // Same issuer rule as production. 0.7 uses absolute-URI syntax only:
    // no case folding, no resolution, and no scheme or host allowlist.
    if payload.spec() == SPEC_VERSION_07 {
        if !is_absolute_uri(&claims.issuer) {
            return Err(Error::Header("0.7 CWT iss must be an absolute URI"));
        }
    } else if claims.issuer.is_empty() {
        return Err(Error::Header("CWT iss must not be empty"));
    }
    if claims.subject.as_slice() != payload.site_id().as_bytes() {
        return Err(Error::Header("CWT sub does not match site.id"));
    }
    // Issue #66: Under wilder.pser/0.6 and proposed 0.7, when bindingMode is DIRECT_WITNESS,
    // attestation.witnessKey and the protected CWT `iss` value MUST be textually
    // equal. This check does not apply to DELEGATED_WITNESS mode or to earlier
    // profile versions. It establishes only a naming convention; it does not
    // establish that the signature-verification key is authentically associated
    // with either identifier or that genuine TEE hardware produced the
    // signature.
    if (payload.spec() == SPEC_VERSION_06 || payload.spec() == SPEC_VERSION_07)
        && matches!(
            payload.attestation_binding_mode(),
            crate::BindingMode::DirectWitness
        )
        && claims.issuer != payload.witness_key()
    {
        return Err(Error::Header(if payload.spec() == SPEC_VERSION_07 {
            "DIRECT_WITNESS witnessKey and CWT iss must be textually equal under wilder.pser/0.7"
        } else {
            "DIRECT_WITNESS witnessKey and CWT iss must be textually equal under wilder.pser/0.6"
        }));
    }
    if statement.unprotected.alg.is_some()
        || statement.unprotected.content_type.is_some()
        || statement
            .unprotected
            .rest
            .iter()
            .any(|(label, _)| label == &Label::Int(CWT_CLAIMS_LABEL))
    {
        return Err(Error::Header(
            "profile headers must not appear in the unprotected map",
        ));
    }
    Ok(())
}
