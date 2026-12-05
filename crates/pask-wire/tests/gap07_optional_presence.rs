// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Wilder Management Inc. (d/b/a Wilder Robotics)
//! Optional outer envelope members keep absence, explicit null, and a value apart.
//!
//! `site.envelope.geobounds` and `site.envelope.temporal` may each be omitted
//! on `wilder.pser/0.7`, including both at once. Omission is not rewritten to
//! null, and a null is not dropped. 0.5 and 0.6 still require both members.
//! A present `temporal` null is not an open window and is not an omission.
//!
//! Accepted bytes and chain hashes are built from `serde_json::Value` plus
//! JCS and SHA-256, not from `Payload` serialization. Negative cases carry a
//! hash of that original object and a signature over those bytes.
#![cfg(feature = "alloc")]

use coset::{CborSerializable, CoseSign1Builder, HeaderBuilder, cbor::Value, iana};
use ed25519_dalek::{Signer, SigningKey};
use pask_wire::{Error, Payload, canonicalize_json, sha256_prefixed, verify_ed25519};
use serde_json::{Map, Value as Json, json};

const LEGACY_GEOBOUNDS: &str = "0.5 and 0.6 require site.envelope.geobounds";
const LEGACY_TEMPORAL: &str = "0.5 and 0.6 require site.envelope.temporal";
const TEMPORAL_NULL: &str = "site.envelope.temporal must be an object when present";
const HASH_MISMATCH: &str = "chain.hash does not match payload";
const TEMPORAL_ORDER: &str = "temporal end precedes its start";
const UTC_Z: &str = "timestamp must use UTC Z notation";
const RFC3339: &str = "timestamp must be valid RFC 3339";

/// Both optional outer members omitted. This text is the expected JCS, including
/// `chain.hash` over the same object with that member removed. It is not built
/// by `Payload` at runtime.
const BOTH_OMISSIONS_JCS: &str = r#"{"actor":{"class":"AUTONOMOUS","id":"actor:robot-alpha-01","operator":"operator:wilder-robotics"},"adapter":{"ackDigest":"sha256:4444444444444444444444444444444444444444444444444444444444444444","ackProvenance":"THIRD_PARTY","endpoint":"endpoint:res-001","mode":"WRITE_ONLY","postedAt":"2026-10-15T14:00:05Z","system":"example.ticketing"},"attestation":{"bindingMode":"DIRECT_WITNESS","measuredBoot":{"chain":"sha256:98a6efd412bb768ea7f090e8228401c11bc72a7caae44170395445c097d5ffa1","components":[{"digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","name":"bl1"}]},"platformEvidence":{"digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","encoding":"opaque/1"},"sealedEvidence":{"digest":"sha256:3333333333333333333333333333333333333333333333333333333333333333","encoding":"opaque/1","sizeBytes":4096},"teeClass":"arm.cca","validity":{"notAfter":"2026-10-15T15:00:00Z","notBefore":"2026-10-15T13:00:00Z"},"witnessKey":"key:tee:res-001-witness-01"},"chain":{"hash":"sha256:801ef435aba0a37a048e07a925c11420a66a3076b898524568286df144f2604d","prevHash":null,"seq":0},"engagement":{"contentDigest":null,"envelopeConformance":"WITHIN","evidenceDigest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","id":"eng:res-001:20261015-140000","outcomeClass":"COMPLETED","type":"patrol","window":{"end":"2026-10-15T14:00:00Z","start":"2026-10-15T13:30:00Z"}},"id":"uuid:00000000-0000-4000-8000-000000000001","issuerAffiliation":"NOT_DISCLOSED","site":{"class":"residential","envelope":{"digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","id":"env:res-001:2026-Q4"},"id":"site:res-001"},"spec":"wilder.pser/0.7","ts":"2026-10-15T14:00:00Z"}"#;

fn ed_key() -> SigningKey {
    SigningKey::from_bytes(&[17; 32])
}

fn base(spec: &str) -> Json {
    let mut value: Json =
        serde_json::from_str(pask_wire::testvectors::MINIMAL_VALID_PAYLOAD).unwrap();
    value["spec"] = json!(spec);
    if spec == pask_wire::SPEC_VERSION_07 {
        value["engagement"]["contentDigest"] = Json::Null;
    }
    value
}

fn envelope(value: &mut Json) -> &mut Map<String, Json> {
    value["site"]["envelope"].as_object_mut().unwrap()
}

fn omit_geobounds(value: &mut Json) {
    envelope(value).remove("geobounds");
}

fn omit_temporal(value: &mut Json) {
    envelope(value).remove("temporal");
}

fn omit_both(value: &mut Json) {
    omit_geobounds(value);
    omit_temporal(value);
}

/// Canonical bytes of `value` with `chain.hash` replaced by SHA-256 over the
/// JCS of the same object after that member is removed.
fn with_independent_hash(mut value: Json) -> (Json, Vec<u8>) {
    value["chain"].as_object_mut().unwrap().remove("hash");
    let without_hash = canonicalize_json(&serde_json::to_vec(&value).unwrap()).unwrap();
    let digest = sha256_prefixed(&without_hash);
    value["chain"]["hash"] = json!(digest);
    let canonical = canonicalize_json(&serde_json::to_vec(&value).unwrap()).unwrap();
    (value, canonical)
}

fn content_type(spec: &str) -> &'static str {
    match spec {
        pask_wire::SPEC_VERSION => pask_wire::CONTENT_TYPE,
        pask_wire::SPEC_VERSION_06 => pask_wire::CONTENT_TYPE_06,
        pask_wire::SPEC_VERSION_07 => pask_wire::CONTENT_TYPE_07,
        other => panic!("unsupported spec {other}"),
    }
}

fn sign(payload_jcs: &[u8], value: &Json) -> Vec<u8> {
    let spec = value["spec"].as_str().unwrap();
    let site = value["site"]["id"].as_str().unwrap();
    let issuer = value["attestation"]["witnessKey"].as_str().unwrap();
    let subject = if spec == pask_wire::SPEC_VERSION_07 {
        Value::Text(site.to_string())
    } else {
        Value::Bytes(site.as_bytes().to_vec())
    };
    let claims = Value::Map(vec![
        (Value::Integer(1i64.into()), Value::Text(issuer.to_string())),
        (Value::Integer(2i64.into()), subject),
    ]);
    let protected = HeaderBuilder::new()
        .algorithm(iana::Algorithm::EdDSA)
        .content_type(content_type(spec).to_string())
        .value(15, claims)
        .build();
    CoseSign1Builder::new()
        .protected(protected)
        .payload(payload_jcs.to_vec())
        .create_signature(&[], |data| ed_key().sign(data).to_bytes().to_vec())
        .build()
        .to_vec()
        .unwrap()
}

fn verify_error(payload_jcs: &[u8], value: &Json) -> Error {
    verify_ed25519(&sign(payload_jcs, value), &ed_key().verifying_key())
        .expect_err("expected rejection")
}

fn assert_not_masked(error: &Error) {
    assert_ne!(error, &Error::Signature);
    assert_ne!(error, &Error::Validation(HASH_MISMATCH));
    assert_ne!(error, &Error::NonCanonicalPayload);
}

fn assert_json_contains(error: &Error, text: &str) {
    assert_not_masked(error);
    match error {
        Error::Json(message) => assert!(
            message.contains(text),
            "expected JSON error containing {text:?}, got {message}"
        ),
        other => panic!("expected JSON error containing {text:?}, got {other:?}"),
    }
}

fn text(bytes: &[u8]) -> &str {
    core::str::from_utf8(bytes).unwrap()
}

fn envelope_object(canonical: &str) -> &str {
    let marker = "\"envelope\":";
    let start = canonical.find(marker).unwrap() + marker.len();
    let mut depth = 0;
    for (index, byte) in canonical[start..].bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &canonical[start..start + index + 1];
                }
            }
            _ => {}
        }
    }
    panic!("envelope object not found");
}

#[test]
fn pinned_both_omissions_parse_to_the_same_bytes() {
    let payload = Payload::from_json(BOTH_OMISSIONS_JCS.as_bytes()).unwrap();
    assert_eq!(payload.to_jcs().unwrap(), BOTH_OMISSIONS_JCS.as_bytes());
    assert_eq!(
        payload.chain_hash(),
        "sha256:801ef435aba0a37a048e07a925c11420a66a3076b898524568286df144f2604d"
    );
    let statement = sign(
        BOTH_OMISSIONS_JCS.as_bytes(),
        &serde_json::from_str(BOTH_OMISSIONS_JCS).unwrap(),
    );
    let verified = verify_ed25519(&statement, &ed_key().verifying_key()).unwrap();
    assert_eq!(verified.to_jcs().unwrap(), BOTH_OMISSIONS_JCS.as_bytes());
}

#[test]
fn stored_05_vector_keeps_null_geobounds_and_open_temporal_end() {
    let payload = Payload::from_json(pask_wire::testvectors::MINIMAL_VALID_JCS.as_bytes()).unwrap();
    assert_eq!(
        payload.to_jcs().unwrap(),
        pask_wire::testvectors::MINIMAL_VALID_JCS.as_bytes()
    );
    let parsed: Json = serde_json::from_slice(&payload.to_jcs().unwrap()).unwrap();
    assert!(parsed["site"]["envelope"]["geobounds"].is_null());
    assert!(parsed["site"]["envelope"]["temporal"]["ends"].is_null());
    assert!(parsed["site"]["envelope"]["temporal"]["starts"].is_string());
}

#[test]
fn each_omission_and_both_round_trip_under_07() {
    let cases = [
        ("geobounds", omit_geobounds as fn(&mut Json)),
        ("temporal", omit_temporal as fn(&mut Json)),
        ("both", omit_both as fn(&mut Json)),
    ];
    for (name, edit) in cases {
        let mut value = base(pask_wire::SPEC_VERSION_07);
        edit(&mut value);
        let (value, canonical) = with_independent_hash(value);
        let payload = Payload::from_json(&canonical).unwrap_or_else(|error| {
            panic!("{name} omission was rejected: {error}");
        });
        assert_eq!(payload.to_jcs().unwrap(), canonical, "{name}");
        assert_eq!(
            payload.chain_hash(),
            value["chain"]["hash"].as_str().unwrap(),
            "{name}"
        );
        let verified = verify_ed25519(&sign(&canonical, &value), &ed_key().verifying_key())
            .unwrap_or_else(|error| panic!("{name} signature path: {error}"));
        assert_eq!(verified.to_jcs().unwrap(), canonical, "{name}");
        assert_eq!(verified.spec(), pask_wire::SPEC_VERSION_07);

        let rendered = text(&canonical);
        match name {
            "geobounds" => {
                assert!(!rendered.contains("\"geobounds\""));
                assert!(rendered.contains("\"temporal\""));
            }
            "temporal" => {
                assert!(rendered.contains("\"geobounds\":null"));
                assert!(!rendered.contains("\"temporal\""));
            }
            "both" => {
                assert!(!rendered.contains("\"geobounds\""));
                assert!(!rendered.contains("\"temporal\""));
                assert_eq!(
                    envelope_object(rendered),
                    "{\"digest\":\"sha256:0000000000000000000000000000000000000000000000000000000000000000\",\"id\":\"env:res-001:2026-Q4\"}"
                );
                assert_eq!(rendered, BOTH_OMISSIONS_JCS);
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn present_values_and_historical_nulls_round_trip() {
    let mut present = base(pask_wire::SPEC_VERSION_07);
    envelope(&mut present).insert("geobounds".to_string(), json!("geo:block-1"));
    envelope(&mut present)["temporal"]["starts"] = json!("2026-10-01T00:00:00Z");
    envelope(&mut present)["temporal"]["ends"] = json!("2026-10-31T00:00:00Z");
    let (present, present_bytes) = with_independent_hash(present);
    let payload = Payload::from_json(&present_bytes).unwrap();
    assert_eq!(payload.to_jcs().unwrap(), present_bytes);
    let rendered = text(&present_bytes);
    assert!(rendered.contains("\"geobounds\":\"geo:block-1\""));
    assert!(rendered.contains(
        "\"temporal\":{\"ends\":\"2026-10-31T00:00:00Z\",\"starts\":\"2026-10-01T00:00:00Z\"}"
    ));
    let verified =
        verify_ed25519(&sign(&present_bytes, &present), &ed_key().verifying_key()).unwrap();
    assert_eq!(verified.to_jcs().unwrap(), present_bytes);

    for spec in [
        pask_wire::SPEC_VERSION,
        pask_wire::SPEC_VERSION_06,
        pask_wire::SPEC_VERSION_07,
    ] {
        let mut historical = base(spec);
        envelope(&mut historical)["geobounds"] = Json::Null;
        envelope(&mut historical)["temporal"]["starts"] = Json::Null;
        envelope(&mut historical)["temporal"]["ends"] = Json::Null;
        let (historical, bytes) = with_independent_hash(historical);
        let payload = Payload::from_json(&bytes).unwrap_or_else(|error| {
            panic!("{spec} historical nulls rejected: {error}");
        });
        assert_eq!(payload.to_jcs().unwrap(), bytes, "{spec}");
        let rendered = text(&bytes);
        assert!(
            rendered.contains("\"geobounds\":null"),
            "{spec} dropped explicit null geobounds: {rendered}"
        );
        assert!(
            rendered.contains("\"temporal\":{\"ends\":null,\"starts\":null}"),
            "{spec} dropped inner temporal nulls: {rendered}"
        );
        let verified = verify_ed25519(&sign(&bytes, &historical), &ed_key().verifying_key())
            .unwrap_or_else(|error| panic!("{spec} historical null signature path: {error}"));
        assert_eq!(verified.to_jcs().unwrap(), bytes, "{spec}");
    }
}

#[test]
fn omission_hash_is_not_the_explicit_null_hash() {
    let mut omitted = base(pask_wire::SPEC_VERSION_07);
    omit_geobounds(&mut omitted);
    omit_temporal(&mut omitted);
    let mut nulled = base(pask_wire::SPEC_VERSION_07);
    envelope(&mut nulled)["geobounds"] = Json::Null;
    envelope(&mut nulled)["temporal"] = Json::Null;
    let (_, omitted_bytes) = with_independent_hash(omitted);
    let (_, nulled_bytes) = with_independent_hash(nulled);
    assert_ne!(omitted_bytes, nulled_bytes);
    let omitted_payload = Payload::from_json(&omitted_bytes).unwrap();
    assert_eq!(omitted_payload.to_jcs().unwrap(), omitted_bytes);
    assert_eq!(
        Payload::from_json(&nulled_bytes).unwrap_err(),
        Error::Validation(TEMPORAL_NULL)
    );
}

#[test]
fn production_rehash_keeps_omission_and_does_not_invent_null() {
    let mut value = base(pask_wire::SPEC_VERSION_07);
    omit_geobounds(&mut value);
    omit_temporal(&mut value);
    let produced = Payload::from_json_for_production(&serde_json::to_vec(&value).unwrap()).unwrap();
    let (_, canonical) = with_independent_hash(value);
    assert_eq!(produced.to_jcs().unwrap(), canonical);
    assert!(!text(&produced.to_jcs().unwrap()).contains("\"geobounds\""));
    assert!(!text(&produced.to_jcs().unwrap()).contains("\"temporal\""));
}

#[test]
fn legacy_profiles_still_reject_each_omission_and_both() {
    let edits = [
        (
            "geobounds",
            omit_geobounds as fn(&mut Json),
            LEGACY_GEOBOUNDS,
        ),
        ("temporal", omit_temporal as fn(&mut Json), LEGACY_TEMPORAL),
        ("both", omit_both as fn(&mut Json), LEGACY_GEOBOUNDS),
    ];
    for spec in [pask_wire::SPEC_VERSION, pask_wire::SPEC_VERSION_06] {
        for (name, edit, message) in edits {
            let mut value = base(spec);
            edit(&mut value);
            let (value, canonical) = with_independent_hash(value);
            assert_eq!(
                Payload::from_json(&canonical).unwrap_err(),
                Error::Validation(message),
                "{spec} {name}"
            );
            assert_eq!(
                verify_error(&canonical, &value),
                Error::Validation(message),
                "{spec} {name} signed"
            );
        }
    }
}

#[test]
fn explicit_temporal_null_is_not_absence_on_any_profile() {
    for spec in [
        pask_wire::SPEC_VERSION,
        pask_wire::SPEC_VERSION_06,
        pask_wire::SPEC_VERSION_07,
    ] {
        let mut value = base(spec);
        envelope(&mut value)["temporal"] = Json::Null;
        let (value, canonical) = with_independent_hash(value);
        assert!(text(&canonical).contains("\"temporal\":null"), "{spec}");
        assert_eq!(
            Payload::from_json(&canonical).unwrap_err(),
            Error::Validation(TEMPORAL_NULL),
            "{spec}"
        );
        assert_eq!(
            verify_error(&canonical, &value),
            Error::Validation(TEMPORAL_NULL),
            "{spec} signed"
        );
    }
}

#[test]
fn invalid_outer_types_fail_before_hash_and_signature() {
    let geobounds_bad = [
        ("integer", json!(1)),
        ("boolean", json!(true)),
        ("array", json!([])),
        ("object", json!({})),
    ];
    for (name, bad) in geobounds_bad {
        let mut value = base(pask_wire::SPEC_VERSION_07);
        envelope(&mut value).insert("geobounds".to_string(), bad);
        let (value, canonical) = with_independent_hash(value);
        let parsed = Payload::from_json(&canonical).unwrap_err();
        assert_json_contains(&parsed, "invalid type");
        assert!(
            format!("{parsed:?}").contains("invalid type"),
            "{name} did not fail as a type error: {parsed:?}"
        );
        assert_json_contains(&verify_error(&canonical, &value), "invalid type");
    }
    for spec in [pask_wire::SPEC_VERSION, pask_wire::SPEC_VERSION_06] {
        let mut value = base(spec);
        envelope(&mut value).insert("geobounds".to_string(), json!(1));
        let (value, canonical) = with_independent_hash(value);
        assert_json_contains(&Payload::from_json(&canonical).unwrap_err(), "invalid type");
        assert_json_contains(&verify_error(&canonical, &value), "invalid type");
    }
    let temporal_bad = [
        (json!("window"), "invalid type"),
        (json!(1), "invalid type"),
        (json!(true), "invalid type"),
        (json!([]), "invalid length"),
    ];
    for (bad, fragment) in temporal_bad {
        let mut value = base(pask_wire::SPEC_VERSION_07);
        envelope(&mut value).insert("temporal".to_string(), bad);
        let (value, canonical) = with_independent_hash(value);
        assert_json_contains(&Payload::from_json(&canonical).unwrap_err(), fragment);
        assert_json_contains(&verify_error(&canonical, &value), fragment);
    }
}

#[test]
fn malformed_present_temporal_keeps_its_predicate() {
    let cases: [(&str, Json, &str); 5] = [
        (
            "reversed",
            json!({"starts": "2026-10-02T00:00:00Z", "ends": "2026-10-01T00:00:00Z"}),
            TEMPORAL_ORDER,
        ),
        (
            "offset",
            json!({"starts": "2026-10-01T00:00:00+00:00", "ends": null}),
            UTC_Z,
        ),
        (
            "not-zulu",
            json!({"starts": "not-a-timestamp", "ends": null}),
            UTC_Z,
        ),
        (
            "unparseable",
            json!({"starts": "2026-13-40T00:00:00Z", "ends": null}),
            RFC3339,
        ),
        ("empty-bound", json!({"starts": "", "ends": null}), UTC_Z),
    ];
    for (name, temporal, message) in cases {
        let mut value = base(pask_wire::SPEC_VERSION_07);
        envelope(&mut value).insert("temporal".to_string(), temporal);
        let (value, canonical) = with_independent_hash(value);
        assert_eq!(
            Payload::from_json(&canonical).unwrap_err(),
            Error::Validation(message),
            "{name}"
        );
        assert_eq!(
            verify_error(&canonical, &value),
            Error::Validation(message),
            "{name} signed"
        );
    }

    let structural = [
        (json!({}), "missing field `starts`"),
        (json!({"starts": null}), "missing field `ends`"),
        (
            json!({"starts": "2026-10-01T00:00:00Z", "ends": null, "extra": 1}),
            "unknown field `extra`",
        ),
        (json!({"starts": 1, "ends": null}), "invalid type"),
    ];
    for (temporal, text_fragment) in structural {
        let mut value = base(pask_wire::SPEC_VERSION_07);
        envelope(&mut value).insert("temporal".to_string(), temporal);
        let (value, canonical) = with_independent_hash(value);
        assert_json_contains(&Payload::from_json(&canonical).unwrap_err(), text_fragment);
        assert_json_contains(&verify_error(&canonical, &value), text_fragment);
    }
}

#[test]
fn hash_and_signature_failures_stay_distinct_from_omission() {
    let mut value = base(pask_wire::SPEC_VERSION_07);
    omit_geobounds(&mut value);
    omit_temporal(&mut value);
    let (value, canonical) = with_independent_hash(value);
    let hash = value["chain"]["hash"].as_str().unwrap();
    let mut flipped = hash.as_bytes().to_vec();
    let digit = b"sha256:".len();
    flipped[digit] = if flipped[digit] == b'a' { b'b' } else { b'a' };
    let flipped = String::from_utf8(flipped).unwrap();
    let broken = String::from_utf8(canonical.clone())
        .unwrap()
        .replace(hash, &flipped)
        .into_bytes();
    assert_eq!(
        verify_error(&broken, &value),
        Error::Validation(HASH_MISMATCH)
    );

    let mut statement = sign(&canonical, &value);
    let last = statement.len() - 1;
    statement[last] ^= 0x01;
    assert_eq!(
        verify_ed25519(&statement, &ed_key().verifying_key()).unwrap_err(),
        Error::Signature
    );
}

#[test]
fn unknown_envelope_member_stays_rejected_on_an_omission() {
    let mut value = base(pask_wire::SPEC_VERSION_07);
    omit_geobounds(&mut value);
    envelope(&mut value).insert("extra".to_string(), json!("no"));
    let (value, canonical) = with_independent_hash(value);
    assert_json_contains(
        &Payload::from_json(&canonical).unwrap_err(),
        "unknown field `extra`",
    );
    assert_json_contains(&verify_error(&canonical, &value), "unknown field `extra`");
}

#[test]
fn omission_does_not_skip_the_07_content_digest_rule() {
    let mut value = base(pask_wire::SPEC_VERSION_07);
    omit_geobounds(&mut value);
    omit_temporal(&mut value);
    value["engagement"]
        .as_object_mut()
        .unwrap()
        .remove("contentDigest");
    let (value, canonical) = with_independent_hash(value);
    assert_eq!(
        verify_error(&canonical, &value),
        Error::Validation("0.7 requires explicit null or SHA-256 contentDigest")
    );
}

#[test]
fn equal_temporal_bounds_stay_accepted() {
    let mut value = base(pask_wire::SPEC_VERSION_07);
    envelope(&mut value)["temporal"]["starts"] = json!("2026-10-01T00:00:00Z");
    envelope(&mut value)["temporal"]["ends"] = json!("2026-10-01T00:00:00Z");
    let (_, canonical) = with_independent_hash(value);
    let payload = Payload::from_json(&canonical).unwrap();
    assert_eq!(payload.to_jcs().unwrap(), canonical);
    assert!(text(&canonical).contains(
        "\"temporal\":{\"ends\":\"2026-10-01T00:00:00Z\",\"starts\":\"2026-10-01T00:00:00Z\"}"
    ));
}

#[test]
fn empty_geobounds_string_stays_present() {
    let mut value = base(pask_wire::SPEC_VERSION_07);
    envelope(&mut value).insert("geobounds".to_string(), json!(""));
    let (_, canonical) = with_independent_hash(value);
    let payload = Payload::from_json(&canonical).unwrap();
    assert_eq!(payload.to_jcs().unwrap(), canonical);
    assert!(text(&canonical).contains("\"geobounds\":\"\""));
}

#[cfg(feature = "es256")]
mod es256 {
    use super::{
        LEGACY_GEOBOUNDS, TEMPORAL_NULL, base, envelope, omit_geobounds, omit_temporal,
        with_independent_hash,
    };
    use p256::ecdsa::signature::Signer as _;
    use pask_wire::{Error, Payload, verify_es256};
    use serde_json::Value as Json;

    fn key() -> p256::ecdsa::SigningKey {
        p256::ecdsa::SigningKey::from_bytes((&[7u8; 32]).into()).unwrap()
    }

    fn sign(payload_jcs: &[u8], value: &Json) -> Vec<u8> {
        use coset::{CborSerializable, CoseSign1Builder, HeaderBuilder, cbor::Value, iana};
        let site = value["site"]["id"].as_str().unwrap();
        let issuer = value["attestation"]["witnessKey"].as_str().unwrap();
        let claims = Value::Map(vec![
            (Value::Integer(1i64.into()), Value::Text(issuer.to_string())),
            (Value::Integer(2i64.into()), Value::Text(site.to_string())),
        ]);
        let protected = HeaderBuilder::new()
            .algorithm(iana::Algorithm::ES256)
            .content_type(pask_wire::CONTENT_TYPE_07.to_string())
            .value(15, claims)
            .build();
        CoseSign1Builder::new()
            .protected(protected)
            .payload(payload_jcs.to_vec())
            .create_signature(&[], |data| {
                let signature: p256::ecdsa::Signature = key().sign(data);
                signature.to_bytes().to_vec()
            })
            .build()
            .to_vec()
            .unwrap()
    }

    #[test]
    fn es256_omission_verifies_and_temporal_null_does_not() {
        let mut omitted = base(pask_wire::SPEC_VERSION_07);
        omit_geobounds(&mut omitted);
        omit_temporal(&mut omitted);
        let (omitted, canonical) = with_independent_hash(omitted);
        let verified = verify_es256(&sign(&canonical, &omitted), key().verifying_key()).unwrap();
        assert_eq!(verified.to_jcs().unwrap(), canonical);

        let mut nulled = base(pask_wire::SPEC_VERSION_07);
        envelope(&mut nulled).insert("temporal".to_string(), Json::Null);
        let (nulled, canonical) = with_independent_hash(nulled);
        assert_eq!(
            verify_es256(&sign(&canonical, &nulled), key().verifying_key()).unwrap_err(),
            Error::Validation(TEMPORAL_NULL)
        );

        let mut legacy = base(pask_wire::SPEC_VERSION_06);
        omit_geobounds(&mut legacy);
        legacy["attestation"]["bindingMode"] = serde_json::json!("DELEGATED_WITNESS");
        let (legacy, canonical) = with_independent_hash(legacy);
        let site = legacy["site"]["id"].as_str().unwrap();
        let issuer = "key:issuer:different";
        let bytes = {
            use coset::{CborSerializable, CoseSign1Builder, HeaderBuilder, cbor::Value, iana};
            let claims = Value::Map(vec![
                (Value::Integer(1i64.into()), Value::Text(issuer.to_string())),
                (
                    Value::Integer(2i64.into()),
                    Value::Bytes(site.as_bytes().to_vec()),
                ),
            ]);
            let protected = HeaderBuilder::new()
                .algorithm(iana::Algorithm::ES256)
                .content_type(pask_wire::CONTENT_TYPE_06.to_string())
                .value(15, claims)
                .build();
            CoseSign1Builder::new()
                .protected(protected)
                .payload(canonical.clone())
                .create_signature(&[], |data| {
                    let signature: p256::ecdsa::Signature = key().sign(data);
                    signature.to_bytes().to_vec()
                })
                .build()
                .to_vec()
                .unwrap()
        };
        assert_eq!(
            verify_es256(&bytes, key().verifying_key()).unwrap_err(),
            Error::Validation(LEGACY_GEOBOUNDS)
        );
        let _ = Payload::from_json(&canonical).unwrap_err();
    }
}
