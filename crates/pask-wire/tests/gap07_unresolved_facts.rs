// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Wilder Management Inc. (d/b/a Wilder Robotics) <rob@wilder-robotics.com>
// See LICENSING.md in the workspace root.

//! GAP07-03 (F44/F45): visible unresolved Issuer-published facts.
//!
//! Expectations live in `fixtures/gap07_unresolved_facts/case-inventory.json`.
//! That file was committed before the reporting behavior existed and is pinned
//! here by digest, so an expectation cannot be changed to follow the output.
//! Every key is a public synthetic test key. `CallerAuthenticatedExternal`
//! inputs below are conditional synthetic assertions, not independent
//! authentication. The cases show bounded reporting only: not retrieval,
//! positive resolution, conformance, or interoperability with a service.

#![cfg(feature = "alloc")]

use pask_wire::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const INVENTORY: &str = include_str!("fixtures/gap07_unresolved_facts/case-inventory.json");
const INVENTORY_SHA256: &str = "07df19737e8793f47eb4a5953b080b9ea76bfa89bc48386453242381a969e1fd";
const MANIFEST: &str = include_str!("fixtures/gap07_unresolved_facts/manifest.json");

fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/fixtures/gap07_unresolved_facts/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|error| panic!("{path}: {error}"))
}
fn key(name: &str) -> [u8; 32] {
    fixture(name).try_into().expect("32-byte public key")
}
fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
fn inventory() -> Value {
    serde_json::from_str(INVENTORY).expect("inventory is JSON")
}
fn cases(inventory: &Value) -> &Vec<Value> {
    inventory["cases"].as_array().expect("cases")
}
fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_else(|| panic!("text: {value}"))
}
fn auth() -> BindingProvenance<'static> {
    BindingProvenance::CallerAuthenticated {
        authority: "SYNTHETIC TEST caller assertion, not independent authentication",
        evidence_ref: "fixtures/gap07_unresolved_facts/manifest.json",
    }
}
fn origin(value: &Value) -> TrustInputOrigin {
    match text(value) {
        "caller-authenticated-external" => TrustInputOrigin::CallerAuthenticatedExternal,
        "local-simulation" => TrustInputOrigin::LocalSimulation,
        other => panic!("origin {other}"),
    }
}

fn status(finding: &InspectionFinding) -> &'static str {
    match finding.status {
        InspectionStatus::Passed => "passed",
        InspectionStatus::Failed => "failed",
        InspectionStatus::Unsupported => "unsupported",
        InspectionStatus::Unestablished => "unestablished",
        InspectionStatus::NotEvaluated => "not-evaluated",
    }
}
fn kind(name: &str) -> IssuerFactKind {
    match name {
        "delegation-credential" => IssuerFactKind::DelegationCredential,
        "service-affiliation-disclosure" => IssuerFactKind::ServiceAffiliationDisclosure,
        other => panic!("kind {other}"),
    }
}
fn reason(name: &str) -> IssuerFactFailureReason {
    match name {
        "not-attempted" => IssuerFactFailureReason::NotAttempted,
        "unreachable" => IssuerFactFailureReason::Unreachable,
        "retrieved-absent" => IssuerFactFailureReason::RetrievedAbsent,
        "unreadable" => IssuerFactFailureReason::Unreadable,
        other => panic!("reason {other}"),
    }
}
fn reason_name(reason: IssuerFactFailureReason) -> &'static str {
    match reason {
        IssuerFactFailureReason::NotAttempted => "not-attempted",
        IssuerFactFailureReason::Unreachable => "unreachable",
        IssuerFactFailureReason::RetrievedAbsent => "retrieved-absent",
        IssuerFactFailureReason::Unreadable => "unreadable",
    }
}
fn fact(finding: &IssuerFactFinding) -> Value {
    let mut value = json!({
        "applicability": match finding.applicability {
            IssuerFactApplicability::Applicable => "applicable",
            IssuerFactApplicability::NotApplicable => "not-applicable",
            IssuerFactApplicability::NotEvaluated => "not-evaluated",
        },
        "outcome": match finding.outcome {
            IssuerFactOutcome::Undetermined => "undetermined",
            IssuerFactOutcome::NotApplicable => "not-applicable",
            IssuerFactOutcome::NotEvaluated => "not-evaluated",
        },
        "reason": finding.reason.map(reason_name),
        "origin": finding.origin.map(|origin| match origin {
            IssuerFactReasonOrigin::InternalNotAttempted => "internal-not-attempted",
            IssuerFactReasonOrigin::CallerReportedFailure => "caller-reported-failure",
        }),
        "applied_metadata_index": finding.applied_metadata_index,
        "code": finding.code,
    });
    if finding.kind == IssuerFactKind::ServiceAffiliationDisclosure {
        value["attachment_index"] = json!(finding.context.attachment_index);
        value["service_identity"] = json!(finding.context.service_identity);
        value["service_identifier_standing"] = json!(
            finding
                .context
                .service_identifier_standing
                .map(|standing| match standing {
                    ServiceIdentifierStanding::Unauthenticated => "unauthenticated",
                    ServiceIdentifierStanding::AssociatedUnderCallerAssertedTrust => {
                        "associated-under-caller-asserted-trust"
                    }
                })
        );
    }
    value
}

/// The report, restated in the inventory's vocabulary.
fn observed(report: &PserVerificationReport<'_>) -> Value {
    json!({
        "dimensions": {
            "entry_point": status(&report.entry_point),
            "outer_structure": status(&report.outer_structure),
            "profile_support": status(&report.profile_support),
            "payload": status(&report.payload),
            "headers": status(&report.headers),
            "issuer_signature": status(&report.issuer_signature),
            "issuer_key_association": status(&report.issuer_key_association),
            "issuer_identity_trust": status(&report.issuer_identity_trust),
            "acceptable_receipt_condition": status(&report.acceptable_receipt_condition),
            "pser_prerequisites": status(&report.pser_prerequisites),
            "whole_profile_assurance": status(&report.whole_profile_assurance),
        },
        "receipts": report.receipts().iter().map(|receipt| json!({
            "structure": status(&receipt.structure),
            "ts_signature": status(&receipt.ts_signature),
            "inclusion": status(&receipt.inclusion),
            "acceptable_for_registration": status(&receipt.acceptable_for_registration),
        })).collect::<Vec<_>>(),
        "delegation": fact(&report.facts.delegation),
        "affiliation_scope": match report.facts.service_affiliation_scope {
            ServiceAffiliationScope::PerAttachedReceipt => "per-attached-receipt",
            ServiceAffiliationScope::NoAttachedReceipts => "no-attached-receipts",
            ServiceAffiliationScope::NotEvaluated => "not-evaluated",
        },
        "service_affiliations": report.facts.service_affiliations.iter().map(fact).collect::<Vec<_>>(),
        "metadata_input": match report.facts.metadata_input {
            FactMetadataInputStatus::NoneSupplied => "none-supplied",
            FactMetadataInputStatus::AllApplied => "all-applied",
            FactMetadataInputStatus::SomeRejected => "some-rejected",
            FactMetadataInputStatus::ExcessRejected => "excess-rejected",
        },
        "metadata": report.facts.metadata.iter().map(|finding| json!({
            "disposition": match finding.disposition {
                FactMetadataDisposition::Applied => "applied",
                FactMetadataDisposition::Mismatched => "mismatched",
                FactMetadataDisposition::Duplicate => "duplicate",
                FactMetadataDisposition::Excess => "excess",
                FactMetadataDisposition::FactNotApplicable => "fact-not-applicable",
                FactMetadataDisposition::ContextNotEvaluated => "context-not-evaluated",
                FactMetadataDisposition::Malformed => "malformed",
            },
            "code": finding.code,
        })).collect::<Vec<_>>(),
    })
}

/// Runs one inventory case, optionally with its caller metadata removed.
fn run(inventory: &Value, case: &Value, with_metadata: bool) -> Value {
    let statement = fixture(text(&case["statement"]));
    let issuer_text = text(&case["issuer"]);
    let trust = &case["trust"];
    let case_key = trust["issuer_key"].as_str().map(key);
    let issuer = case_key.map(|bytes| IssuerKeyInput {
        public_key: TsPublicKey::Ed25519(bytes),
        algorithm: -8,
        issuer: issuer_text,
        provenance: auth(),
        origin: origin(&trust["issuer_origin"]),
        evaluation_time: Some(150),
        valid_from: Some(100),
        valid_until: Some(200),
        explicitly_distrusted: false,
    });
    let services = &inventory["inputs"]["services"];
    let trusted: Vec<(&str, [u8; 32])> = trust["trusted_services"]
        .as_array()
        .expect("trusted services")
        .iter()
        .map(|name| {
            let service = &services[text(name)];
            (text(&service["identity"]), key(text(&service["key"])))
        })
        .collect();
    let identities: Vec<&str> = trusted.iter().map(|(identity, _)| *identity).collect();
    let rows: Vec<TsKeyAssociation<'_>> = trusted
        .iter()
        .map(|(identity, bytes)| TsKeyAssociation {
            service_identity: identity,
            public_key: TsPublicKey::Ed25519(*bytes),
            algorithm: -8,
            provenance: auth(),
            kid_hint: None,
            valid_from: Some(100),
            valid_until: Some(200),
            explicitly_distrusted: false,
        })
        .collect();
    let context = TsTrustContext {
        accepted_ts_identities: &identities,
        associations: &rows,
        evaluation_time: Some(150),
        rotation_policy: Some(RotationPolicy::ValidAtEvaluationTimeV1),
        provisioned_by: Some("SYNTHETIC TEST ASSERTION"),
        origin: origin(&trust["service_origin"]),
    };
    let inputs = StatementVerificationInputs {
        issuer: issuer.as_ref(),
        services: &context,
        expected_digest: None,
        subject: SubjectPolicy::None,
        application: StatementApplicationPolicy::None,
    };
    let items: Vec<CallerReportedFactFailure<'_>> = case["metadata"]
        .as_array()
        .expect("metadata")
        .iter()
        .filter(|_| with_metadata)
        .map(|item| {
            let binding = &item["binding"];
            CallerReportedFactFailure {
                kind: kind(text(&item["kind"])),
                reason: reason(text(&item["reason"])),
                statement_sha256: match text(&binding["statement"]) {
                    "this" => sha256(&statement),
                    other => sha256(&fixture(other)),
                },
                issuer: match text(&binding["issuer"]) {
                    "this" => issuer_text,
                    other => other,
                },
                issuer_key: match text(&binding["issuer_key"]) {
                    "this" => case_key.expect("'this' needs a case issuer key"),
                    other => key(other),
                },
                attachment_index: item["attachment_index"].as_u64().map(|n| n as usize),
                service_identity: item["service_identity"].as_str(),
            }
        })
        .collect();
    let report = verify_pser_statement(
        &statement,
        &inputs,
        &items,
        &TransparentStatementPolicy::default(),
    );
    assert_eq!(report.encoded_statement, statement.as_slice());
    assert_eq!(report.facts.metadata_items_supplied, items.len());
    // Original Receipt bytes are retained exactly as attached.
    for receipt in report.receipts() {
        assert!(
            statement
                .windows(receipt.encoded_receipt.len())
                .any(|window| window == receipt.encoded_receipt.as_slice())
        );
    }
    observed(&report)
}

#[test]
fn inventory_is_the_precommitted_expectation_file() {
    assert_eq!(hex::encode(sha256(INVENTORY.as_bytes())), INVENTORY_SHA256);
}

#[test]
fn vectors_match_their_manifest() {
    let manifest: Value = serde_json::from_str(MANIFEST).unwrap();
    let files = manifest["files"].as_object().unwrap();
    assert_eq!(files.len(), 15);
    for (name, digest) in files {
        assert_eq!(hex::encode(sha256(&fixture(name))), text(digest), "{name}");
    }
}

#[test]
fn every_inventory_case_matches_its_stated_expectation() {
    let inventory = inventory();
    let cases = cases(&inventory);
    assert_eq!(cases.len(), 29);
    for case in cases {
        assert_eq!(
            run(&inventory, case, true),
            case["expect"],
            "case {}",
            case["id"]
        );
    }
}

#[test]
fn both_facts_cover_not_attempted_and_every_supplied_reason() {
    let inventory = inventory();
    for fact_kind in ["delegation-credential", "service-affiliation-disclosure"] {
        let applied = |origin: &str, reason: &str| {
            cases(&inventory).iter().any(|case| {
                let expect = &case["expect"];
                let findings: Vec<&Value> = if fact_kind == "delegation-credential" {
                    vec![&expect["delegation"]]
                } else {
                    expect["service_affiliations"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .collect()
                };
                findings.iter().any(|finding| {
                    finding["outcome"] == "undetermined"
                        && finding["origin"] == origin
                        && finding["reason"] == reason
                })
            })
        };
        assert!(
            applied("internal-not-attempted", "not-attempted"),
            "{fact_kind}"
        );
        for reason in [
            "not-attempted",
            "unreachable",
            "retrieved-absent",
            "unreadable",
        ] {
            assert!(
                applied("caller-reported-failure", reason),
                "{fact_kind} {reason}"
            );
        }
    }
    let ids: Vec<&str> = cases(&inventory)
        .iter()
        .map(|case| text(&case["id"]))
        .collect();
    for control in [
        "direct-witness-delegation-not-applicable",
        "mismatch-statement-digest",
        "mismatch-issuer-text",
        "mismatch-issuer-key",
        "mismatch-attachment-index",
        "mismatch-service-identity",
        "duplicate-delegation-items",
        "duplicate-affiliation-items",
        "excess-items",
    ] {
        assert!(ids.contains(&control), "{control}");
    }
}

#[test]
fn no_case_expects_acceptance_and_no_fact_outcome_is_positive() {
    let inventory = inventory();
    for case in cases(&inventory) {
        let expect = &case["expect"];
        assert_eq!(
            expect["dimensions"]["whole_profile_assurance"], "unestablished",
            "{}",
            case["id"]
        );
        let mut outcomes = vec![&expect["delegation"]["outcome"]];
        outcomes.extend(
            expect["service_affiliations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|finding| &finding["outcome"]),
        );
        for outcome in outcomes {
            assert!(
                ["undetermined", "not-applicable", "not-evaluated"].contains(&text(outcome)),
                "{}",
                case["id"]
            );
        }
    }
}

/// Caller metadata may change only a fact's reason, origin and applied index,
/// and the metadata-input findings. Every signature, key-trust, Receipt and
/// prerequisite dimension, and every fact outcome, is the same without it.
#[test]
fn caller_metadata_changes_no_dimension_and_no_fact_outcome() {
    let inventory = inventory();
    let mut compared = 0;
    for case in cases(&inventory) {
        if case["metadata"].as_array().unwrap().is_empty() {
            continue;
        }
        let with = run(&inventory, case, true);
        let without = run(&inventory, case, false);
        for stable in ["dimensions", "receipts", "affiliation_scope"] {
            assert_eq!(with[stable], without[stable], "{} {stable}", case["id"]);
        }
        let facts = |report: &Value| {
            let mut all = vec![report["delegation"].clone()];
            all.extend(report["service_affiliations"].as_array().unwrap().clone());
            all
        };
        for (a, b) in facts(&with).iter().zip(facts(&without).iter()) {
            for stable in [
                "applicability",
                "outcome",
                "code",
                "attachment_index",
                "service_identity",
                "service_identifier_standing",
            ] {
                assert_eq!(a[stable], b[stable], "{} {stable}", case["id"]);
            }
            // Without metadata the reason is the internal default or nothing.
            assert!(b["applied_metadata_index"].is_null());
            if b["outcome"] == "undetermined" {
                assert_eq!(b["reason"], "not-attempted");
                assert_eq!(b["origin"], "internal-not-attempted");
            } else {
                assert!(b["reason"].is_null() && b["origin"].is_null());
            }
        }
        assert_eq!(without["metadata_input"], "none-supplied");
        compared += 1;
    }
    assert!(compared >= 20, "compared {compared}");
}

/// The existing predicates still read the same vectors the same way.
#[test]
fn existing_predicates_are_unchanged_on_the_vectors() {
    let issuer = ed25519_dalek::VerifyingKey::from_bytes(&key("issuer-key.bin")).unwrap();
    for (name, mode) in [
        ("direct-statement.cbor", BindingMode::DirectWitness),
        ("direct-transparent.cbor", BindingMode::DirectWitness),
        ("delegated-statement.cbor", BindingMode::DelegatedWitness),
        ("delegated-transparent.cbor", BindingMode::DelegatedWitness),
        (
            "delegated-transparent-two-services.cbor",
            BindingMode::DelegatedWitness,
        ),
        (
            "delegated-transparent-opaque-attachment.cbor",
            BindingMode::DelegatedWitness,
        ),
    ] {
        let payload = verify_ed25519(&fixture(name), &issuer).expect(name);
        assert_eq!(payload.spec(), SPEC_VERSION_07);
        assert_eq!(payload.attestation_binding_mode(), &mode);
    }
    assert!(matches!(
        verify_ed25519(&fixture("unparseable-payload-transparent.cbor"), &issuer),
        Err(Error::Json(_))
    ));
    for (statement, candidate) in [
        ("direct-statement.cbor", "direct-candidate.cbor"),
        ("direct-transparent.cbor", "direct-candidate.cbor"),
        ("delegated-statement.cbor", "delegated-candidate.cbor"),
        ("delegated-transparent.cbor", "delegated-candidate.cbor"),
        (
            "delegated-transparent-two-services.cbor",
            "delegated-candidate.cbor",
        ),
        (
            "delegated-transparent-opaque-attachment.cbor",
            "delegated-candidate.cbor",
        ),
    ] {
        assert_eq!(
            derive_candidate_entry(&fixture(statement)).unwrap(),
            fixture(candidate),
            "{statement}"
        );
    }
}
