// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Wilder Management Inc. (d/b/a Wilder Robotics)
//! Proposed 0.7 checks for the six-value TEE class set and absolute-URI issuer.
//!
//! 0.5 and 0.6 expectations in this file are the behavior this change must
//! leave in place. Negative 0.7 cases are signed over a payload whose chain
//! hash was recomputed, so a validator error is not a hash or signature error.
#![cfg(feature = "alloc")]

use coset::{CborSerializable, CoseSign1Builder, HeaderBuilder, cbor::Value, iana};
use ed25519_dalek::{Signer, SigningKey};
use pask_wire::{
    Error, Payload, SPEC_VERSION, SPEC_VERSION_06, canonicalize_json, produce_ed25519,
    sha256_prefixed, verify_ed25519,
};
use serde_json::{Value as Json, json};

const TEE_CLASSES: [&str; 6] = [
    "intel.tdx",
    "amd.sev-snp",
    "arm.cca",
    "nvidia.h100-cc",
    "nvidia.jetson-thor-cc",
    "aws.nitro-enclave",
];

const TEE_REJECTED: &str = "0.7 teeClass is outside the exact six-value set";
const URI_REJECTED: &str = "0.7 CWT iss must be an absolute URI";
const HASH_REJECTED: &str = "chain.hash does not match payload";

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

fn with_hash(mut value: Json) -> Json {
    value["chain"].as_object_mut().unwrap().remove("hash");
    let canonical = canonicalize_json(&serde_json::to_vec(&value).unwrap()).unwrap();
    value["chain"]["hash"] = json!(sha256_prefixed(&canonical));
    value
}

fn jcs(value: &Json) -> Vec<u8> {
    canonicalize_json(&serde_json::to_vec(value).unwrap()).unwrap()
}

fn site_id(value: &Json) -> &str {
    value["site"]["id"].as_str().unwrap()
}

fn sign_ed25519(payload_jcs: &[u8], site_id: &str, issuer: &str) -> Vec<u8> {
    let claims = Value::Map(vec![
        (Value::Integer(1i64.into()), Value::Text(issuer.to_string())),
        (
            Value::Integer(2i64.into()),
            Value::Text(site_id.to_string()),
        ),
    ]);
    let protected = HeaderBuilder::new()
        .algorithm(iana::Algorithm::EdDSA)
        .content_type(pask_wire::CONTENT_TYPE_07.to_string())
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

fn produce_07(tee: &str, witness: &str, mode: &str) -> Payload {
    let mut value = base(pask_wire::SPEC_VERSION_07);
    value["attestation"]["teeClass"] = json!(tee);
    value["attestation"]["witnessKey"] = json!(witness);
    value["attestation"]["bindingMode"] = json!(mode);
    Payload::from_json_for_production(&serde_json::to_vec(&value).unwrap()).unwrap()
}

fn tee_error(value: &Json) -> Error {
    match Payload::from_json_for_production(&serde_json::to_vec(value).unwrap()) {
        Err(error) => error,
        Ok(_) => panic!("expected teeClass rejection"),
    }
}

#[test]
fn all_six_classes_round_trip_on_ed25519() {
    for class in TEE_CLASSES {
        let payload = produce_07(class, "key:tee:res-001-witness-01", "DIRECT_WITNESS");
        let statement = produce_ed25519(&payload, payload.witness_key(), &ed_key()).unwrap();
        let verified = verify_ed25519(&statement, &ed_key().verifying_key()).unwrap();
        assert_eq!(verified.attestation_tee_class(), class);
        assert_eq!(verified.spec(), pask_wire::SPEC_VERSION_07);
        assert_eq!(verified.to_jcs().unwrap(), payload.to_jcs().unwrap());
    }
}

#[test]
fn tee_variants_rejected_at_the_validator_with_a_valid_signature() {
    let rejected = [
        "",
        " ",
        " arm.cca",
        "arm.cca ",
        "arm.cca\n",
        "arm. cca",
        "ARM.CCA",
        "Arm.cca",
        "INTEL.TDX",
        "intel.sgx",
        "arm64",
        "x86_64",
    ];
    for class in rejected {
        let mut value = base(pask_wire::SPEC_VERSION_07);
        value["attestation"]["teeClass"] = json!(class);
        assert_eq!(
            tee_error(&value),
            Error::Validation(TEE_REJECTED),
            "{class:?}"
        );
        let value = with_hash(value);
        let statement = sign_ed25519(&jcs(&value), site_id(&value), "key:tee:res-001-witness-01");
        assert_eq!(
            verify_ed25519(&statement, &ed_key().verifying_key()).unwrap_err(),
            Error::Validation(TEE_REJECTED),
            "{class:?}"
        );
    }
}

#[test]
fn hash_mismatch_is_distinct_from_tee_rejection() {
    let value = base(pask_wire::SPEC_VERSION_07);
    let statement = sign_ed25519(&jcs(&value), site_id(&value), "key:tee:res-001-witness-01");
    assert_eq!(
        verify_ed25519(&statement, &ed_key().verifying_key()).unwrap_err(),
        Error::Validation(HASH_REJECTED)
    );
}

#[test]
fn bad_signature_is_distinct_from_validator_rejection() {
    let payload = produce_07("arm.cca", "key:tee:res-001-witness-01", "DIRECT_WITNESS");
    let mut statement = produce_ed25519(&payload, payload.witness_key(), &ed_key()).unwrap();
    let last = statement.len() - 1;
    statement[last] ^= 0x01;
    assert_eq!(
        verify_ed25519(&statement, &ed_key().verifying_key()).unwrap_err(),
        Error::Signature
    );
}

#[test]
fn absolute_uris_round_trip_without_normalization() {
    let accepted = [
        "https://issuer.example/keys/1",
        "http://issuer.example/keys/1",
        "HTTP://issuer.example/Keys/1",
        "urn:example:pask:issuer",
        "mailto:ops@example.test",
        "did:example:123456",
        "tag:example.com,2026:issuer",
        "https://issuer.example/a/../b?x=1",
        "http:",
        "key:tee:res-001-witness-01",
    ];
    for issuer in accepted {
        let payload = produce_07("nvidia.h100-cc", issuer, "DIRECT_WITNESS");
        let statement = produce_ed25519(&payload, issuer, &ed_key()).unwrap();
        let verified = verify_ed25519(&statement, &ed_key().verifying_key()).unwrap();
        assert_eq!(verified.witness_key(), issuer);
        assert_eq!(verified.attestation_tee_class(), "nvidia.h100-cc");
    }
}

#[test]
fn non_absolute_issuers_fail_at_production_and_verification() {
    let rejected = [
        "",
        " ",
        " https://issuer.example/keys/1",
        "https://issuer.example/keys/1 ",
        "/keys/1",
        "keys/1",
        "//issuer.example/keys/1",
        "http://[",
        "https://issuer.example/a b",
        ":",
        "1http://issuer.example/",
        "https://issuer.example/keys/1#frag",
        "https://issuer.example/keys/1#",
        "not-a-uri",
    ];
    let payload = produce_07("arm.cca", "key:tee:res-001-witness-01", "DIRECT_WITNESS");
    let value = with_hash(base(pask_wire::SPEC_VERSION_07));
    for issuer in rejected {
        assert_eq!(
            produce_ed25519(&payload, issuer, &ed_key()).unwrap_err(),
            Error::Header(URI_REJECTED),
            "produce {issuer:?}"
        );
        let statement = sign_ed25519(&jcs(&value), site_id(&value), issuer);
        assert_eq!(
            verify_ed25519(&statement, &ed_key().verifying_key()).unwrap_err(),
            Error::Header(URI_REJECTED),
            "verify {issuer:?}"
        );
    }
}

#[test]
fn direct_witness_equality_stays_exact() {
    let left = "https://issuer.example/a/../b";
    let payload = produce_07("amd.sev-snp", left, "DIRECT_WITNESS");
    let statement = produce_ed25519(&payload, left, &ed_key()).unwrap();
    assert_eq!(
        verify_ed25519(&statement, &ed_key().verifying_key())
            .unwrap()
            .witness_key(),
        left
    );

    let unequal = [
        "https://issuer.example/b",
        "https://issuer.example/A/../b",
        "HTTP://issuer.example/a/../b",
        "https://issuer.example/a/../b/",
    ];
    for issuer in unequal {
        let statement = produce_ed25519(&payload, issuer, &ed_key()).unwrap();
        assert_eq!(
            verify_ed25519(&statement, &ed_key().verifying_key()).unwrap_err(),
            Error::Header(
                "DIRECT_WITNESS witnessKey and CWT iss must be textually equal under wilder.pser/0.7"
            ),
            "{issuer}"
        );
    }

    let delegated = produce_07(
        "aws.nitro-enclave",
        "https://witness.example/tee",
        "DELEGATED_WITNESS",
    );
    let statement = produce_ed25519(&delegated, "urn:example:issuer", &ed_key()).unwrap();
    let verified = verify_ed25519(&statement, &ed_key().verifying_key()).unwrap();
    assert_eq!(verified.witness_key(), "https://witness.example/tee");
    assert_eq!(
        verified.attestation_binding_mode(),
        &pask_wire::BindingMode::DelegatedWitness
    );
}

#[test]
fn legacy_profiles_keep_nonempty_class_and_issuer_rules() {
    for spec in [SPEC_VERSION, SPEC_VERSION_06] {
        let mut value = base(spec);
        value["attestation"]["teeClass"] = json!("intel.sgx");
        value["attestation"]["bindingMode"] = json!("DELEGATED_WITNESS");
        let payload = Payload::from_json_for_production(&serde_json::to_vec(&value).unwrap())
            .unwrap_or_else(|error| panic!("{spec} unknown class: {error}"));
        assert_eq!(payload.attestation_tee_class(), "intel.sgx");
        for issuer in ["not-a-uri", "/relative", "https://issuer.example/a#frag"] {
            let statement = produce_ed25519(&payload, issuer, &ed_key()).unwrap_or_else(|error| {
                panic!("{spec} should still produce issuer {issuer:?}: {error}")
            });
            let verified = verify_ed25519(&statement, &ed_key().verifying_key())
                .unwrap_or_else(|error| panic!("{spec} should still verify {issuer:?}: {error}"));
            assert_eq!(verified.spec(), spec);
        }
        assert_eq!(
            produce_ed25519(&payload, "", &ed_key()).unwrap_err(),
            Error::Header("CWT iss must not be empty")
        );

        value["attestation"]["teeClass"] = json!("");
        assert_eq!(
            Payload::from_json_for_production(&serde_json::to_vec(&value).unwrap()).unwrap_err(),
            Error::Validation("required string must not be empty")
        );

        value["attestation"]["teeClass"] = json!("ARM.CCA");
        value["attestation"]["bindingMode"] = json!("DIRECT_WITNESS");
        let direct = Payload::from_json_for_production(&serde_json::to_vec(&value).unwrap())
            .unwrap_or_else(|error| panic!("{spec} wrong-case class: {error}"));
        assert_eq!(direct.attestation_tee_class(), "ARM.CCA");
    }

    let legacy =
        Payload::from_json_for_production(&serde_json::to_vec(&base(SPEC_VERSION)).unwrap())
            .unwrap();
    verify_ed25519(
        &produce_ed25519(&legacy, "key:tee:different", &ed_key()).unwrap(),
        &ed_key().verifying_key(),
    )
    .expect("0.5 does not apply the 0.7 equality rule");

    let v06 =
        Payload::from_json_for_production(&serde_json::to_vec(&base(SPEC_VERSION_06)).unwrap())
            .unwrap();
    assert_eq!(
        verify_ed25519(
            &produce_ed25519(&v06, "key:tee:different", &ed_key()).unwrap(),
            &ed_key().verifying_key(),
        )
        .unwrap_err(),
        Error::Header(
            "DIRECT_WITNESS witnessKey and CWT iss must be textually equal under wilder.pser/0.6"
        )
    );
}

#[cfg(feature = "es256")]
mod es256 {
    use super::{
        HASH_REJECTED, TEE_CLASSES, TEE_REJECTED, URI_REJECTED, base, jcs, site_id, with_hash,
    };
    use coset::{CborSerializable, CoseSign1Builder, HeaderBuilder, cbor::Value, iana};
    use p256::ecdsa::signature::Signer as _;
    use pask_wire::{Error, Payload, produce_es256, verify_es256};
    use serde_json::json;

    fn key() -> p256::ecdsa::SigningKey {
        p256::ecdsa::SigningKey::from_bytes((&[7u8; 32]).into()).unwrap()
    }

    fn sign(payload_jcs: &[u8], site_id: &str, issuer: &str) -> Vec<u8> {
        let claims = Value::Map(vec![
            (Value::Integer(1i64.into()), Value::Text(issuer.to_string())),
            (
                Value::Integer(2i64.into()),
                Value::Text(site_id.to_string()),
            ),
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

    fn build(tee: &str, witness: &str) -> Payload {
        let mut value = base(pask_wire::SPEC_VERSION_07);
        value["attestation"]["teeClass"] = json!(tee);
        value["attestation"]["witnessKey"] = json!(witness);
        Payload::from_json_for_production(&serde_json::to_vec(&value).unwrap()).unwrap()
    }

    #[test]
    fn classes_uris_and_distinct_failures() {
        for class in TEE_CLASSES {
            let payload = build(class, "key:tee:res-001-witness-01");
            let statement = produce_es256(&payload, payload.witness_key(), &key()).unwrap();
            let verified = verify_es256(&statement, key().verifying_key()).unwrap();
            assert_eq!(verified.attestation_tee_class(), class);
        }

        let issuer = "urn:example:pask:issuer";
        let payload = build("intel.tdx", issuer);
        let statement = produce_es256(&payload, issuer, &key()).unwrap();
        assert_eq!(
            verify_es256(&statement, key().verifying_key())
                .unwrap()
                .witness_key(),
            issuer
        );

        let mut bad_class = base(pask_wire::SPEC_VERSION_07);
        bad_class["attestation"]["teeClass"] = json!("Arm.cca");
        assert_eq!(
            Payload::from_json_for_production(&serde_json::to_vec(&bad_class).unwrap())
                .unwrap_err(),
            Error::Validation(TEE_REJECTED)
        );
        let bad_class = with_hash(bad_class);
        assert_eq!(
            verify_es256(
                &sign(
                    &jcs(&bad_class),
                    site_id(&bad_class),
                    "key:tee:res-001-witness-01"
                ),
                key().verifying_key()
            )
            .unwrap_err(),
            Error::Validation(TEE_REJECTED)
        );

        let good = build("arm.cca", "key:tee:res-001-witness-01");
        assert_eq!(
            produce_es256(&good, "/relative", &key()).unwrap_err(),
            Error::Header(URI_REJECTED)
        );
        let hashed = with_hash(base(pask_wire::SPEC_VERSION_07));
        assert_eq!(
            verify_es256(
                &sign(
                    &jcs(&hashed),
                    site_id(&hashed),
                    "https://issuer.example/a#frag"
                ),
                key().verifying_key()
            )
            .unwrap_err(),
            Error::Header(URI_REJECTED)
        );

        let unchanged = base(pask_wire::SPEC_VERSION_07);
        assert_eq!(
            verify_es256(
                &sign(
                    &jcs(&unchanged),
                    site_id(&unchanged),
                    "key:tee:res-001-witness-01"
                ),
                key().verifying_key()
            )
            .unwrap_err(),
            Error::Validation(HASH_REJECTED)
        );

        let mut statement = produce_es256(&good, good.witness_key(), &key()).unwrap();
        let last = statement.len() - 1;
        statement[last] ^= 0x01;
        assert_eq!(
            verify_es256(&statement, key().verifying_key()).unwrap_err(),
            Error::Signature
        );

        let v06 = base(pask_wire::SPEC_VERSION_06);
        let legacy = Payload::from_json_for_production(&serde_json::to_vec(&v06).unwrap()).unwrap();
        let mut delegated = v06;
        delegated["attestation"]["bindingMode"] = json!("DELEGATED_WITNESS");
        delegated["attestation"]["teeClass"] = json!("x86_64");
        let delegated =
            Payload::from_json_for_production(&serde_json::to_vec(&delegated).unwrap()).unwrap();
        let statement = produce_es256(&delegated, "not-a-uri", &key()).unwrap();
        assert_eq!(
            verify_es256(&statement, key().verifying_key())
                .unwrap()
                .attestation_tee_class(),
            "x86_64"
        );
        assert_eq!(
            verify_es256(
                &produce_es256(&legacy, "key:tee:different", &key()).unwrap(),
                key().verifying_key()
            )
            .unwrap_err(),
            Error::Header(
                "DIRECT_WITNESS witnessKey and CWT iss must be textually equal under wilder.pser/0.6"
            )
        );
    }
}
