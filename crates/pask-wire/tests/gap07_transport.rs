// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Wilder Management Inc. (d/b/a Wilder Robotics) <rob@wilder-robotics.com>
// pask-wire is licensed Apache-2.0. No commercial agreement is required to use,
// modify or redistribute it; see LICENSING.md in the workspace root.

//! GAP07-04: one explicit COSE tag-18 transmission wrapper.
//!
//! Negative cases start from a statement `verify_ed25519` accepts, or from a
//! complete CBOR item whose only fault is the named one. The fixed keys are
//! public synthetic test seeds.

#![cfg(feature = "alloc")]

use coset::{CborSerializable, CoseSign1Builder, HeaderBuilder, cbor::Value};
use ed25519_dalek::{Signature, Signer, SigningKey};
use pask_wire::{
    Error, Payload, derive_candidate_entry, produce_ed25519, sha256_prefixed, verify_ed25519,
    wrap_cose_sign1_tag18,
};

const PARSE: &str = "failed to parse COSE_Sign1 CBOR";
const TRAILING: &str = "trailing bytes after COSE_Sign1";
const OTHER_TAG: &str = "unsupported tag wrapper; only tag 18 is accepted";
const NESTED: &str = "nested tag wrapper is not a single tag-18 COSE_Sign1";
const NOT_SIGN1: &str = "COSE_Sign1 must be an array or a single tag-18 wrapper";
const NOT_ARRAY: &str = "COSE_Sign1 must be an array";
const NOT_FOUR: &str = "COSE_Sign1 must have exactly 4 elements";
const PROTECTED: &str = "protected header must be a byte string";
const UNPROTECTED: &str = "unprotected header must be a map";
const DETACHED: &str =
    "detached payload (null) is not permitted; payload must be present as a byte string";
const PAYLOAD: &str = "payload must be a byte string";
const SIGNATURE: &str = "signature must be a byte string";

fn ed_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn produced(seed: u8) -> (Payload, SigningKey, Vec<u8>) {
    let payload =
        Payload::from_json_for_production(pask_wire::testvectors::MINIMAL_VALID_PAYLOAD.as_bytes())
            .unwrap();
    let key = ed_key(seed);
    let statement = produce_ed25519(&payload, payload.witness_key(), &key).unwrap();
    (payload, key, statement)
}

fn encode(value: &Value) -> Vec<u8> {
    let mut output = Vec::new();
    coset::cbor::ser::into_writer(value, &mut output).unwrap();
    output
}

fn decode(bytes: &[u8]) -> Value {
    let mut cursor = bytes;
    let value: Value = coset::cbor::de::from_reader(&mut cursor).unwrap();
    assert!(cursor.is_empty(), "test input must be one CBOR item");
    value
}

fn prefix(bytes: &[u8], body: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(bytes.len() + body.len());
    output.extend_from_slice(bytes);
    output.extend_from_slice(body);
    output
}

fn expect_cose(bytes: &[u8], message: &'static str) {
    assert_eq!(
        wrap_cose_sign1_tag18(bytes).unwrap_err(),
        Error::Cose(message),
        "bytes {}",
        hex(bytes)
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sign1(protected: Value, unprotected: Value, payload: Value, signature: Value) -> Value {
    Value::Array(vec![protected, unprotected, payload, signature])
}

fn bytes(value: &[u8]) -> Value {
    Value::Bytes(value.to_vec())
}

fn empty_map() -> Value {
    Value::Map(Vec::new())
}

/// Protected, payload, and signature byte-string contents.
fn pms(encoded: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut value = decode(encoded);
    if let Value::Tag(18, inner) = value {
        assert!(!matches!(inner.as_ref(), Value::Tag(_, _)));
        value = *inner;
    }
    let Value::Array(items) = value else {
        panic!("expected a COSE_Sign1 array");
    };
    let Value::Bytes(protected) = &items[0] else {
        panic!("protected");
    };
    let Value::Bytes(payload) = &items[2] else {
        panic!("payload");
    };
    let Value::Bytes(signature) = &items[3] else {
        panic!("signature");
    };
    (protected.clone(), payload.clone(), signature.clone())
}

fn assert_one_tag18(encoded: &[u8]) {
    match decode(encoded) {
        Value::Tag(18, inner) => {
            assert!(
                !matches!(inner.as_ref(), Value::Tag(_, _)),
                "new transmission form has one tag"
            );
            assert!(matches!(inner.as_ref(), Value::Array(items) if items.len() == 4));
        }
        other => panic!("expected one tag 18, got {other:?}"),
    }
}

#[test]
fn representative_producer_digests_stay_untagged() {
    let (_, _, statement) = produced(9);
    let tagged = wrap_cose_sign1_tag18(&statement).unwrap();
    assert_eq!(&tagged[1..], statement.as_slice());
    assert_eq!(
        sha256_prefixed(&statement),
        "sha256:806b229db1bdba5c6c63c410ba822964a346a84ac4e4c4532d3aa59e661b04ff"
    );
    assert_eq!(
        sha256_prefixed(&tagged),
        "sha256:cb4c16dbd16c1b677375a9a81d66ec56a56d4ea10109e0b7c09aa8698e0386fb"
    );

    let example = pask_wire::canonical_example_07().unwrap();
    assert_eq!(
        sha256_prefixed(example.as_bytes()),
        "sha256:09159096dbeb50c8d1f7a7ad6ff0ea7654127f6813476f84522a7c8399c399ec"
    );
    let payload = Payload::from_json_for_production(example.as_bytes()).unwrap();
    let example_statement = produce_ed25519(&payload, payload.witness_key(), &ed_key(9)).unwrap();
    assert_ne!(example_statement.first(), Some(&0xd2));
    assert_eq!(
        sha256_prefixed(&example_statement),
        "sha256:93590b6ead0315d49e34647b56b0eb853f2b74a296d79f787d9eae4ffff9be12"
    );
}

#[test]
fn new_output_is_one_tag18_prefix_over_unchanged_inner_bytes() {
    let (payload, key, statement) = produced(9);
    assert_ne!(statement.first(), Some(&0xd2));
    assert!(matches!(decode(&statement), Value::Array(_)));
    let verified = verify_ed25519(&statement, &key.verifying_key()).unwrap();
    assert_eq!(verified, payload);

    let tagged = wrap_cose_sign1_tag18(&statement).unwrap();
    assert_eq!(tagged.first(), Some(&0xd2));
    assert_eq!(&tagged[1..], statement.as_slice());
    assert_one_tag18(&tagged);
    assert_eq!(pms(&statement), pms(&tagged));
    assert_eq!(
        derive_candidate_entry(&statement).unwrap(),
        derive_candidate_entry(&tagged).unwrap()
    );
    assert_ne!(sha256_prefixed(&statement), sha256_prefixed(&tagged));
    assert_eq!(
        verify_ed25519(&tagged, &key.verifying_key()).unwrap(),
        payload
    );
    assert_eq!(wrap_cose_sign1_tag18(&tagged).unwrap(), tagged);
}

#[test]
fn already_tagged_input_is_returned_unchanged() {
    let (payload, key, statement) = produced(9);
    let canonical = wrap_cose_sign1_tag18(&statement).unwrap();
    let longer = prefix(&[0xd8, 0x12], &statement);
    assert_ne!(longer, canonical);

    assert_eq!(wrap_cose_sign1_tag18(&canonical).unwrap(), canonical);
    assert_eq!(wrap_cose_sign1_tag18(&longer).unwrap(), longer);
    assert_eq!(pms(&canonical), pms(&longer));
    assert_eq!(
        derive_candidate_entry(&canonical).unwrap(),
        derive_candidate_entry(&statement).unwrap()
    );
    assert_eq!(
        derive_candidate_entry(&longer).unwrap(),
        derive_candidate_entry(&statement).unwrap()
    );
    assert_eq!(
        verify_ed25519(&longer, &key.verifying_key()).unwrap(),
        payload
    );
    assert_ne!(sha256_prefixed(&longer), sha256_prefixed(&statement));
    assert_ne!(sha256_prefixed(&canonical), sha256_prefixed(&statement));
}

#[test]
fn noncanonical_inner_encoding_is_not_reserialized() {
    // Payload length uses the one-byte argument form (0x58 0x01) where the
    // shortest form is 0x41. A reserialize would replace those two bytes.
    let inner = [0x84, 0x40, 0xa0, 0x58, 0x01, 0x61, 0x40];
    let tagged = wrap_cose_sign1_tag18(&inner).unwrap();
    assert_eq!(
        tagged.as_slice(),
        &[0xd2, 0x84, 0x40, 0xa0, 0x58, 0x01, 0x61, 0x40]
    );
    assert_eq!(pms(&inner).1, b"a");
    assert_eq!(
        derive_candidate_entry(&inner).unwrap(),
        derive_candidate_entry(&tagged).unwrap()
    );

    let indefinite = [0x9f, 0x40, 0xa0, 0x41, 0x61, 0x41, 0x62, 0xff];
    let tagged_indefinite = wrap_cose_sign1_tag18(&indefinite).unwrap();
    assert_eq!(tagged_indefinite.first(), Some(&0xd2));
    assert_eq!(&tagged_indefinite[1..], &indefinite);

    let indefinite_payload = [0x84, 0x40, 0xa0, 0x5f, 0x41, 0x61, 0xff, 0x40];
    let tagged_payload = wrap_cose_sign1_tag18(&indefinite_payload).unwrap();
    assert_eq!(&tagged_payload[1..], &indefinite_payload);
}

#[test]
fn attachments_stay_in_place_and_do_not_change_the_candidate_entry() {
    let (payload, key, statement) = produced(17);
    let mut items = match decode(&statement) {
        Value::Array(items) => items,
        other => panic!("producer output is an array, got {other:?}"),
    };
    let attachment = b"synthetic-receipt-bytes";
    let Value::Map(map) = &mut items[1] else {
        panic!("unprotected header");
    };
    map.push((
        Value::Integer(pask_wire::RECEIPTS_LABEL.into()),
        Value::Bytes(attachment.to_vec()),
    ));
    let with_attachment = encode(&Value::Array(items));
    verify_ed25519(&with_attachment, &key.verifying_key()).unwrap();

    let tagged = wrap_cose_sign1_tag18(&with_attachment).unwrap();
    assert_eq!(&tagged[1..], with_attachment.as_slice());
    assert_eq!(pms(&with_attachment), pms(&statement));
    assert_eq!(pms(&tagged), pms(&statement));
    assert_eq!(
        derive_candidate_entry(&tagged).unwrap(),
        derive_candidate_entry(&statement).unwrap()
    );

    let Value::Tag(18, inner) = decode(&tagged) else {
        panic!("tag");
    };
    let Value::Array(items) = inner.as_ref() else {
        panic!("array");
    };
    let Value::Map(map) = &items[1] else {
        panic!("map");
    };
    let found = map.iter().find_map(|(label, value)| {
        (label == &Value::Integer(pask_wire::RECEIPTS_LABEL.into())).then_some(value)
    });
    assert_eq!(found, Some(&Value::Bytes(attachment.to_vec())));
    assert_eq!(
        verify_ed25519(&tagged, &key.verifying_key()).unwrap(),
        payload
    );
}

#[test]
fn other_and_nested_tags_fail_on_a_statement_that_verifies() {
    let (payload, key, statement) = produced(9);
    assert_eq!(
        verify_ed25519(&statement, &key.verifying_key()).unwrap(),
        payload
    );

    let tag98 = prefix(&[0xd8, 0x62], &statement);
    assert!(matches!(decode(&tag98), Value::Tag(98, _)));
    expect_cose(&tag98, OTHER_TAG);
    assert_eq!(
        verify_ed25519(&statement, &key.verifying_key()).unwrap(),
        payload
    );

    let minimal = encode(&sign1(
        bytes(&[]),
        empty_map(),
        bytes(b"m"),
        bytes(&[0x11, 0x22]),
    ));
    expect_cose(&prefix(&[0xd1], &minimal), OTHER_TAG);

    let nested = prefix(&[0xd2, 0xd2], &statement);
    assert!(matches!(
        decode(&nested),
        Value::Tag(18, inner) if matches!(inner.as_ref(), Value::Tag(18, _))
    ));
    expect_cose(&nested, NESTED);

    let tag18_around_tag98 = prefix(&[0xd2], &tag98);
    expect_cose(&tag18_around_tag98, NESTED);
}

#[test]
fn trailing_bytes_fail_and_the_statement_without_them_still_verifies() {
    let (payload, key, statement) = produced(9);
    let trailing = prefix(&statement, &[0x00]);
    expect_cose(&trailing, TRAILING);
    let tagged = wrap_cose_sign1_tag18(&statement).unwrap();
    expect_cose(&prefix(&tagged, &[0x00]), TRAILING);
    assert_eq!(
        verify_ed25519(&statement, &key.verifying_key()).unwrap(),
        payload
    );
    assert_eq!(
        verify_ed25519(&tagged, &key.verifying_key()).unwrap(),
        payload
    );
}

#[test]
fn detached_payload_fails_while_the_signature_still_verifies() {
    let key = ed_key(21);
    let protected = HeaderBuilder::new()
        .algorithm(coset::iana::Algorithm::EdDSA)
        .build();
    let detached = CoseSign1Builder::new()
        .protected(protected.clone())
        .create_signature(&[], |data| key.sign(data).to_bytes().to_vec())
        .build();
    detached
        .verify_signature(&[], |signature, data| {
            key.verify(data, &Signature::from_slice(signature).unwrap())
        })
        .unwrap();
    let detached_bytes = detached.to_vec().unwrap();
    match decode(&detached_bytes) {
        Value::Array(items) => {
            assert_eq!(items.len(), 4);
            assert!(matches!(items[2], Value::Null));
            let Value::Bytes(signature) = &items[3] else {
                panic!("signature");
            };
            assert_eq!(signature.len(), 64);
        }
        other => panic!("detached COSE_Sign1 is an array, got {other:?}"),
    }
    expect_cose(&detached_bytes, DETACHED);
    expect_cose(&prefix(&[0xd2], &detached_bytes), DETACHED);

    let attached = CoseSign1Builder::new()
        .protected(protected)
        .payload(b"attached".to_vec())
        .create_signature(&[], |data| key.sign(data).to_bytes().to_vec())
        .build();
    attached
        .verify_signature(&[], |signature, data| {
            key.verify(data, &Signature::from_slice(signature).unwrap())
        })
        .unwrap();
    let attached_bytes = attached.to_vec().unwrap();
    let tagged = wrap_cose_sign1_tag18(&attached_bytes).unwrap();
    assert_eq!(&tagged[1..], attached_bytes.as_slice());
    assert_eq!(pms(&attached_bytes), pms(&tagged));
}

#[test]
fn wrong_outer_shapes_fail_explicitly() {
    let (payload, key, statement) = produced(9);
    assert_eq!(
        verify_ed25519(&statement, &key.verifying_key()).unwrap(),
        payload
    );

    let mut extra = match decode(&statement) {
        Value::Array(items) => items,
        other => panic!("{other:?}"),
    };
    let Value::Bytes(signature) = extra[3].clone() else {
        panic!("signature");
    };
    extra.push(Value::Integer(0.into()));
    let five = encode(&Value::Array(extra));
    expect_cose(&five, NOT_FOUR);
    let Value::Array(items) = decode(&five) else {
        panic!("array");
    };
    assert_eq!(items[3], Value::Bytes(signature));

    let wrapped_bytes = encode(&Value::Tag(18, Box::new(Value::Bytes(statement.clone()))));
    expect_cose(&wrapped_bytes, NOT_ARRAY);
    assert_eq!(
        verify_ed25519(&statement, &key.verifying_key()).unwrap(),
        payload
    );

    let short = Value::Array(vec![bytes(&[0x01]), empty_map(), bytes(b"m")]);
    let cases = [
        (encode(&Value::Map(Vec::new())), NOT_SIGN1),
        (encode(&Value::Integer(1.into())), NOT_SIGN1),
        (
            encode(&Value::Array(vec![bytes(&[]), empty_map(), bytes(b"m")])),
            NOT_FOUR,
        ),
        (
            encode(&sign1(Value::Null, empty_map(), bytes(b"m"), bytes(&[1]))),
            PROTECTED,
        ),
        (
            encode(&sign1(
                bytes(&[]),
                Value::Array(Vec::new()),
                bytes(b"m"),
                bytes(&[1]),
            )),
            UNPROTECTED,
        ),
        (
            encode(&sign1(
                bytes(&[]),
                empty_map(),
                Value::Text("m".into()),
                bytes(&[1]),
            )),
            PAYLOAD,
        ),
        (
            encode(&sign1(
                bytes(&[]),
                empty_map(),
                bytes(b"m"),
                Value::Integer(1.into()),
            )),
            SIGNATURE,
        ),
        (encode(&Value::Tag(18, Box::new(empty_map()))), NOT_ARRAY),
        (encode(&Value::Tag(18, Box::new(short))), NOT_FOUR),
        (Vec::new(), PARSE),
        (vec![0x84], PARSE),
    ];
    for (bytes, message) in cases {
        expect_cose(&bytes, message);
    }
}

#[cfg(feature = "es256")]
#[test]
fn es256_statement_keeps_its_signature_under_the_same_key() {
    let example = pask_wire::canonical_example_07().unwrap();
    let payload = Payload::from_json_for_production(example.as_bytes()).unwrap();
    let key = p256::ecdsa::SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
    let statement = pask_wire::produce_es256(&payload, payload.witness_key(), &key).unwrap();
    assert_ne!(statement.first(), Some(&0xd2));
    assert_eq!(
        sha256_prefixed(&statement),
        "sha256:7f2336456948af4ea8b04fd8d388e53fbb89bd89a97b17a852fe754117669c3c"
    );
    let tagged = wrap_cose_sign1_tag18(&statement).unwrap();
    assert_eq!(tagged.first(), Some(&0xd2));
    assert_eq!(&tagged[1..], statement.as_slice());
    assert_eq!(pms(&statement), pms(&tagged));
    assert_eq!(
        derive_candidate_entry(&statement).unwrap(),
        derive_candidate_entry(&tagged).unwrap()
    );
    assert_ne!(sha256_prefixed(&statement), sha256_prefixed(&tagged));
    assert_eq!(
        pask_wire::verify_es256(&tagged, key.verifying_key()).unwrap(),
        payload
    );
}
