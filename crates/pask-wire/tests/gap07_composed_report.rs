// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Wilder Management Inc. (d/b/a Wilder Robotics) <rob@wilder-robotics.com>
// See LICENSING.md in the workspace root.

//! GAP07-03 (F87): one composed, unsigned, offline report for a presented
//! `wilder.pser/0.7` Ed25519 statement.
//!
//! Every key is a public synthetic test seed. `CallerAuthenticatedExternal`
//! inputs are conditional synthetic assertions made by this test, not
//! independent authentication. Semantic negatives are re-signed with the
//! issuer test seed and given a fresh Receipt for their own candidate entry,
//! so an unrelated signature or inclusion failure cannot mask the target.
//! No case here is a conformance or interoperability claim.

#![cfg(feature = "alloc")]

use InspectionStatus as S;
use coset::cbor::Value as V;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use pask_wire::*;
use sha2::{Digest, Sha256};

const DIRECT: &[u8] = include_bytes!("fixtures/gap07_unresolved_facts/direct-statement.cbor");
const DIRECT_TRANSPARENT: &[u8] =
    include_bytes!("fixtures/gap07_unresolved_facts/direct-transparent.cbor");
const DIRECT_CANDIDATE: &[u8] =
    include_bytes!("fixtures/gap07_unresolved_facts/direct-candidate.cbor");
const DELEGATED: &[u8] = include_bytes!("fixtures/gap07_unresolved_facts/delegated-statement.cbor");
const DELEGATED_TRANSPARENT: &[u8] =
    include_bytes!("fixtures/gap07_unresolved_facts/delegated-transparent.cbor");
const DELEGATED_CANDIDATE: &[u8] =
    include_bytes!("fixtures/gap07_unresolved_facts/delegated-candidate.cbor");
const RECEIPT_A: &[u8] = include_bytes!("fixtures/gap07_unresolved_facts/delegated-receipt-a.cbor");
const RECEIPT_B: &[u8] = include_bytes!("fixtures/gap07_unresolved_facts/delegated-receipt-b.cbor");
const ISSUER_KEY: [u8; 32] = *include_bytes!("fixtures/gap07_unresolved_facts/issuer-key.bin");
const SERVICE_A_KEY: [u8; 32] =
    *include_bytes!("fixtures/gap07_unresolved_facts/service-a-key.bin");
const SERVICE_B_KEY: [u8; 32] =
    *include_bytes!("fixtures/gap07_unresolved_facts/service-b-key.bin");

/// Public synthetic seeds, the same ones the vector generator uses.
const ISSUER_SEED: u8 = 0x47;
const SERVICE_A_SEED: u8 = 0x61;
const SERVICE_B_SEED: u8 = 0x62;

const ISS_DIRECT: &str = "key:tee:res-001-witness-01";
const ISS_DELEGATED: &str = "https://issuer.example.test/gap07-03";
const SITE: &str = "site:res-001";
const TS_A: &str = "https://ts-a.example.test";
const TS_B: &str = "https://ts-b.example.test";

const PREREQUISITES_PASSED: &str =
    "named_prerequisites_only_caller_asserted_not_conformance_or_acceptance";

// ---- CBOR and statement construction -------------------------------------

fn encode(v: &V) -> Vec<u8> {
    let mut b = vec![];
    coset::cbor::ser::into_writer(v, &mut b).unwrap();
    b
}
fn decode(b: &[u8]) -> V {
    coset::cbor::de::from_reader(b).unwrap()
}
fn int(n: i64) -> V {
    V::Integer(n.into())
}
fn parts(b: &[u8]) -> Vec<V> {
    let v = decode(b);
    let v = if let V::Tag(18, x) = v { *x } else { v };
    let V::Array(a) = v else { panic!("array") };
    a
}
fn tagged(p: Vec<V>) -> Vec<u8> {
    encode(&V::Tag(18, Box::new(V::Array(p))))
}
fn bytes_of(v: &V) -> &Vec<u8> {
    let V::Bytes(b) = v else { panic!("bytes") };
    b
}
fn protected(p: &mut [V], edit: impl FnOnce(&mut Vec<(V, V)>)) {
    let V::Map(mut m) = decode(bytes_of(&p[0])) else {
        panic!("map")
    };
    edit(&mut m);
    p[0] = V::Bytes(encode(&V::Map(m)));
}
fn claims(m: &mut [(V, V)]) -> &mut Vec<(V, V)> {
    let V::Map(c) = &mut m.iter_mut().find(|(k, _)| *k == int(15)).unwrap().1 else {
        panic!("claims")
    };
    c
}
fn set(m: &mut [(V, V)], label: i64, value: V) {
    m.iter_mut().find(|(k, _)| *k == int(label)).unwrap().1 = value;
}
fn sign(seed: u8, protected: &V, payload: &V) -> V {
    let signed = encode(&V::Array(vec![
        V::Text("Signature1".into()),
        protected.clone(),
        V::Bytes(vec![]),
        payload.clone(),
    ]));
    V::Bytes(
        SigningKey::from_bytes(&[seed; 32])
            .sign(&signed)
            .to_bytes()
            .to_vec(),
    )
}
fn resign(p: &mut [V]) {
    p[3] = sign(ISSUER_SEED, &p[0], &p[2]);
}
fn payload_json(p: &[V]) -> serde_json::Value {
    serde_json::from_slice(bytes_of(&p[2])).unwrap()
}
/// Stores the JCS form. `rehash` recomputes `chain.hash` the way the profile
/// defines it, so a payload edit does not also become a chain-hash fault.
fn set_payload(p: &mut [V], mut value: serde_json::Value, rehash: bool) {
    if rehash {
        value["chain"].as_object_mut().unwrap().remove("hash");
        let canonical = canonicalize_json(&serde_json::to_vec(&value).unwrap()).unwrap();
        value["chain"]["hash"] = sha256_prefixed(&canonical).into();
    }
    p[2] = V::Bytes(canonicalize_json(&serde_json::to_vec(&value).unwrap()).unwrap());
}
fn candidate(statement: &[u8]) -> Vec<u8> {
    let p = parts(statement);
    encode(&V::Array(vec![
        p[0].clone(),
        V::Map(vec![]),
        p[2].clone(),
        p[3].clone(),
    ]))
}
/// A detached RFC9162_SHA256 Receipt for leaf 0 of a two-leaf tree.
fn receipt(statement: &[u8], seed: u8, service: &str, vds: i64) -> Vec<u8> {
    let leaf = Sha256::digest([&[0][..], candidate(statement).as_slice()].concat());
    let sibling = Sha256::digest(b"\x00gap07-03 independent other leaf");
    let root = Sha256::digest([&[1][..], &leaf[..], &sibling[..]].concat());
    let header = V::Bytes(encode(&V::Map(vec![
        (int(1), int(-8)),
        (int(4), V::Bytes(b"gap07-03".to_vec())),
        (
            int(15),
            V::Map(vec![
                (int(1), V::Text(service.into())),
                (int(2), V::Text(SITE.into())),
            ]),
        ),
        (int(395), int(vds)),
    ])));
    let signature = sign(seed, &header, &V::Bytes(root.to_vec()));
    let proof = encode(&V::Array(vec![
        int(2),
        int(0),
        V::Array(vec![V::Bytes(sibling.to_vec())]),
    ]));
    tagged(vec![
        header,
        V::Map(vec![(
            int(396),
            V::Map(vec![(int(-1), V::Array(vec![V::Bytes(proof)]))]),
        )]),
        V::Null,
        signature,
    ])
}
fn good(statement: &[u8]) -> Vec<u8> {
    receipt(statement, SERVICE_A_SEED, TS_A, 1)
}
fn bad_signature(statement: &[u8]) -> Vec<u8> {
    let mut p = parts(&good(statement));
    let V::Bytes(s) = &mut p[3] else { panic!() };
    s[0] ^= 1;
    tagged(p)
}
fn unsupported_vds(statement: &[u8]) -> Vec<u8> {
    receipt(statement, SERVICE_A_SEED, TS_A, 2)
}
fn untrusted(statement: &[u8]) -> Vec<u8> {
    receipt(statement, SERVICE_B_SEED, TS_B, 1)
}
fn attach(statement: &[u8], receipts: Vec<Vec<u8>>) -> Vec<u8> {
    let mut p = parts(statement);
    let V::Map(u) = &mut p[1] else { panic!() };
    u.retain(|(k, _)| *k != int(394));
    u.push((
        int(394),
        V::Array(receipts.into_iter().map(V::Bytes).collect()),
    ));
    tagged(p)
}
fn unprotected(statement: &[u8], label: i64, value: V) -> Vec<u8> {
    let mut p = parts(statement);
    let V::Map(u) = &mut p[1] else { panic!() };
    u.push((int(label), value));
    tagged(p)
}
/// Edits a statement, re-signs it with the issuer test seed, and attaches a
/// fresh qualifying Receipt for the edited statement's own candidate entry.
fn semantic(base: &[u8], edit: impl FnOnce(&mut Vec<V>)) -> Vec<u8> {
    let mut p = parts(base);
    edit(&mut p);
    resign(&mut p);
    let statement = tagged(p);
    let receipt = good(&statement);
    attach(&statement, vec![receipt])
}
fn payload_edit(base: &[u8], rehash: bool, edit: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
    semantic(base, |p| {
        let mut value = payload_json(p);
        edit(&mut value);
        set_payload(p, value, rehash);
    })
}

// ---- Explicit caller inputs ----------------------------------------------

fn auth() -> BindingProvenance<'static> {
    BindingProvenance::CallerAuthenticated {
        authority: "SYNTHETIC TEST caller assertion, not independent authentication",
        evidence_ref: "fixtures/gap07_unresolved_facts/manifest.json",
    }
}
fn row(identity: &'static str, key: [u8; 32]) -> TsKeyAssociation<'static> {
    TsKeyAssociation {
        service_identity: identity,
        public_key: TsPublicKey::Ed25519(key),
        algorithm: -8,
        provenance: auth(),
        kid_hint: None,
        valid_from: Some(100),
        valid_until: Some(200),
        explicitly_distrusted: false,
    }
}
#[derive(Clone)]
struct Trust {
    issuer: Option<IssuerKeyInput<'static>>,
    rows: Vec<TsKeyAssociation<'static>>,
    accepted: Vec<&'static str>,
    service_origin: TrustInputOrigin,
    application: StatementApplicationPolicy,
    policy: TransparentStatementPolicy,
}
impl Trust {
    fn new(issuer: &'static str) -> Self {
        Self {
            issuer: Some(IssuerKeyInput {
                public_key: TsPublicKey::Ed25519(ISSUER_KEY),
                algorithm: -8,
                issuer,
                provenance: auth(),
                origin: TrustInputOrigin::CallerAuthenticatedExternal,
                evaluation_time: Some(150),
                valid_from: Some(100),
                valid_until: Some(200),
                explicitly_distrusted: false,
            }),
            rows: vec![row(TS_A, SERVICE_A_KEY)],
            accepted: vec![TS_A],
            service_origin: TrustInputOrigin::CallerAuthenticatedExternal,
            application: StatementApplicationPolicy::None,
            policy: TransparentStatementPolicy::default(),
        }
    }
    fn delegated() -> Self {
        Self::new(ISS_DELEGATED)
    }
    fn direct() -> Self {
        Self::new(ISS_DIRECT)
    }
    fn issuer(mut self, edit: impl FnOnce(&mut IssuerKeyInput<'static>)) -> Self {
        edit(self.issuer.as_mut().unwrap());
        self
    }
    fn with<R>(
        &self,
        statement: &[u8],
        items: &[CallerReportedFactFailure<'_>],
        check: impl FnOnce(&PserVerificationReport<'_>) -> R,
    ) -> R {
        let context = TsTrustContext {
            accepted_ts_identities: &self.accepted,
            associations: &self.rows,
            evaluation_time: Some(150),
            rotation_policy: Some(RotationPolicy::ValidAtEvaluationTimeV1),
            provisioned_by: Some("SYNTHETIC TEST ASSERTION"),
            origin: self.service_origin,
        };
        let inputs = StatementVerificationInputs {
            issuer: self.issuer.as_ref(),
            services: &context,
            expected_digest: None,
            subject: SubjectPolicy::None,
            application: self.application.clone(),
        };
        let report = verify_pser_statement(statement, &inputs, items, &self.policy);
        // Invariants of every report, whatever the input.
        assert_eq!(report.encoded_statement, statement);
        assert_eq!(report.policy_id, PSER_REPORT_POLICY_ID);
        assert_eq!(
            dim(&report.whole_profile_assurance),
            (
                S::Unestablished,
                "whole_profile_obligations_remain_unestablished"
            )
        );
        assert_eq!(
            dim(&report.hardware_appraisal),
            (S::NotEvaluated, "hardware_not_implemented")
        );
        if let Some(c) = &report.coordinator {
            assert_eq!(c.overall_profile.status, S::Unestablished);
            assert_eq!(
                dim(&c.application_policy),
                (S::Unestablished, "application_policy_absent")
            );
        }
        if report.pser_prerequisites.status == S::Passed {
            assert_eq!(report.pser_prerequisites.code, PREREQUISITES_PASSED);
            assert!(!report.acceptable_receipt_indices().is_empty());
        }
        check(&report)
    }
    fn run<R>(&self, statement: &[u8], check: impl FnOnce(&PserVerificationReport<'_>) -> R) -> R {
        self.with(statement, &[], check)
    }
}

// ---- Assertions ----------------------------------------------------------

fn dim(f: &InspectionFinding) -> (InspectionStatus, &'static str) {
    (f.status, f.code)
}
fn statuses(r: &PserVerificationReport<'_>) -> [InspectionStatus; 9] {
    [
        r.entry_point.status,
        r.outer_structure.status,
        r.profile_support.status,
        r.payload.status,
        r.headers.status,
        r.issuer_signature.status,
        r.issuer_key_association.status,
        r.issuer_identity_trust.status,
        r.acceptable_receipt_condition.status,
    ]
}
const P: InspectionStatus = S::Passed;
const NE: InspectionStatus = S::NotEvaluated;

/// The issuer signature is valid, one Receipt qualifies, and the Receipt-only
/// condition holds: the named target is the only fault.
fn primitives_stand(r: &PserVerificationReport<'_>) {
    assert_eq!(
        dim(&r.outer_structure),
        (S::Passed, "outer_structure_inspected")
    );
    assert_eq!(
        dim(&r.issuer_signature),
        (S::Passed, "issuer_signature_exact_bytes")
    );
    assert_eq!(r.receipts().len(), 1);
    assert_eq!(r.receipts()[0].ts_signature.status, S::Passed);
    assert_eq!(r.receipts()[0].inclusion.status, S::Passed);
    assert_eq!(
        dim(&r.acceptable_receipt_condition),
        (S::Passed, "at_least_one_acceptable_receipt_caller_trust")
    );
    assert_eq!(r.acceptable_receipt_indices(), [0]);
}
/// The composed dimensions and the unchanged `verify_ed25519` predicate agree
/// on the same bytes, and a failure carries the same error value.
fn agrees_with_existing_predicate(r: &PserVerificationReport<'_>) {
    let existing = verify_ed25519(
        r.encoded_statement,
        &VerifyingKey::from_bytes(&ISSUER_KEY).unwrap(),
    );
    let composed = [&r.payload, &r.headers, &r.issuer_signature]
        .iter()
        .all(|f| f.status == S::Passed);
    assert_eq!(existing.is_ok(), composed, "{existing:?}");
    if let Err(error) = existing {
        assert!(
            r.payload_error.as_ref() == Some(&error)
                || r.header_error.as_ref() == Some(&error)
                || (error == Error::Signature && r.issuer_signature.status == S::Failed),
            "{error:?}"
        );
    }
}
fn blocked_facts(r: &PserVerificationReport<'_>) {
    let d = &r.facts.delegation;
    assert_eq!(d.applicability, IssuerFactApplicability::NotEvaluated);
    assert_eq!(d.outcome, IssuerFactOutcome::NotEvaluated);
    assert_eq!((d.reason, d.origin), (None, None));
    assert_eq!(d.code, "fact_context_not_parseable_blocked");
    for a in &r.facts.service_affiliations {
        assert_eq!(a.outcome, IssuerFactOutcome::NotEvaluated);
        assert_eq!((a.reason, a.origin), (None, None));
    }
}
fn item(
    kind: IssuerFactKind,
    statement: &[u8],
    issuer: &'static str,
) -> CallerReportedFactFailure<'static> {
    CallerReportedFactFailure {
        kind,
        reason: IssuerFactFailureReason::Unreachable,
        statement_sha256: Sha256::digest(statement).into(),
        issuer,
        issuer_key: ISSUER_KEY,
        attachment_index: None,
        service_identity: None,
    }
}

// ---- No Receipt and a qualifying Receipt ---------------------------------

#[test]
fn no_receipt_leaves_registration_unestablished_with_a_valid_signature() {
    for (statement, trust) in [(DIRECT, Trust::direct()), (DELEGATED, Trust::delegated())] {
        trust.run(statement, |r| {
            assert_eq!(statuses(r), [P, P, P, P, P, P, P, P, S::Unestablished]);
            assert_eq!(
                dim(&r.issuer_signature),
                (S::Passed, "issuer_signature_exact_bytes")
            );
            assert_eq!(
                dim(&r.acceptable_receipt_condition),
                (S::Unestablished, "no_acceptable_receipt")
            );
            assert_eq!(
                dim(&r.pser_prerequisites),
                (S::Unestablished, "named_prerequisite_unestablished")
            );
            assert_eq!(r.container(), ReceiptContainerState::Absent);
            assert!(r.receipts().is_empty());
            assert!(r.acceptable_receipt_indices().is_empty());
            assert_eq!(
                r.facts.service_affiliation_scope,
                ServiceAffiliationScope::NoAttachedReceipts
            );
            assert!(r.facts.service_affiliations.is_empty());
            agrees_with_existing_predicate(r);
        });
    }
}

#[test]
fn qualifying_receipt_establishes_the_named_prerequisites_and_nothing_wider() {
    for (statement, candidate, trust, mode) in [
        (
            DIRECT_TRANSPARENT,
            DIRECT_CANDIDATE,
            Trust::direct(),
            BindingMode::DirectWitness,
        ),
        (
            DELEGATED_TRANSPARENT,
            DELEGATED_CANDIDATE,
            Trust::delegated(),
            BindingMode::DelegatedWitness,
        ),
    ] {
        trust.run(statement, |r| {
            assert_eq!(statuses(r), [P; 9]);
            assert_eq!(
                dim(&r.entry_point),
                (S::Passed, "application_policy_input_none")
            );
            assert_eq!(
                dim(&r.profile_support),
                (S::Passed, "pser_0_7_ed25519_supported")
            );
            assert_eq!(
                dim(&r.payload),
                (S::Passed, "payload_0_7_existing_validation")
            );
            assert_eq!(
                dim(&r.headers),
                (S::Passed, "headers_0_7_existing_validation")
            );
            assert_eq!(
                dim(&r.issuer_key_association),
                (S::Passed, "actual_issuer_key_caller_authenticated_binding")
            );
            assert_eq!(
                dim(&r.issuer_identity_trust),
                (S::Passed, "issuer_trust_conditional_on_caller_origin")
            );
            assert_eq!(
                dim(&r.pser_prerequisites),
                (S::Passed, PREREQUISITES_PASSED)
            );
            primitives_stand(r);
            assert_eq!(r.binding_mode.as_ref(), Some(&mode));
            assert_eq!((&r.payload_error, &r.header_error), (&None, &None));
            assert_eq!(r.candidate_entry(), Some(candidate));
            assert_eq!(
                r.statement_sha256,
                Some(<[u8; 32]>::from(Sha256::digest(statement)))
            );
            assert_eq!(r.container(), ReceiptContainerState::Present);
            // The original Receipt bytes are retained, not rebuilt.
            let attached = bytes_of(
                &parts(statement)[1]
                    .as_map()
                    .unwrap()
                    .iter()
                    .find(|(k, _)| *k == int(394))
                    .unwrap()
                    .1
                    .as_array()
                    .unwrap()[0],
            )
            .clone();
            assert_eq!(r.receipts()[0].encoded_receipt, attached);
            assert_eq!(
                dim(&r.receipts()[0].acceptable_for_registration),
                (
                    S::Passed,
                    "single_receipt_registration_evidence_only_not_application_acceptance"
                )
            );
            assert_eq!(
                r.coordinator.as_ref().unwrap().actual_issuer_key,
                Some(ISSUER_KEY)
            );
            agrees_with_existing_predicate(r);
        });
    }
    assert_eq!(
        PserVerificationReport::PREREQUISITE_NAMES,
        [
            "entry_point",
            "outer_structure",
            "profile_support",
            "payload",
            "headers",
            "issuer_signature",
            "issuer_key_association",
            "issuer_identity_trust",
            "acceptable_receipt_condition",
        ]
    );
}

#[test]
fn untagged_local_producer_form_reads_like_the_coordinator_reads_it() {
    let untagged = encode(&V::Array(parts(DELEGATED_TRANSPARENT)));
    assert_ne!(untagged, DELEGATED_TRANSPARENT);
    Trust::delegated().run(&untagged, |r| {
        assert_eq!(statuses(r), [P; 9]);
        assert_eq!(r.candidate_entry(), Some(DELEGATED_CANDIDATE));
        agrees_with_existing_predicate(r);
    });
}

// ---- Issuer key and signature --------------------------------------------

#[test]
fn wrong_issuer_key_fails_the_signature_and_a_valid_receipt_cannot_repair_it() {
    let trust = Trust::delegated().issuer(|k| k.public_key = TsPublicKey::Ed25519(SERVICE_A_KEY));
    trust.run(DELEGATED_TRANSPARENT, |r| {
        assert_eq!(
            dim(&r.issuer_signature),
            (S::Failed, "issuer_signature_invalid")
        );
        assert_eq!(
            dim(&r.issuer_key_association),
            (S::Unestablished, "issuer_key_absent")
        );
        assert_eq!(
            dim(&r.issuer_identity_trust),
            (S::Unestablished, "issuer_trust_absent")
        );
        // The Receipt's own primitive findings are preserved as computed.
        assert_eq!(r.receipts()[0].ts_signature.status, S::Passed);
        assert_eq!(r.receipts()[0].inclusion.status, S::Passed);
        assert_eq!(r.acceptable_receipt_condition.status, S::Passed);
        assert_eq!(r.acceptable_receipt_indices(), [0]);
        // Combined satisfaction is blocked.
        assert_eq!(
            dim(&r.pser_prerequisites),
            (S::Failed, "named_prerequisite_failed")
        );
        // Payload and headers are separate checks and still pass.
        assert_eq!((r.payload.status, r.headers.status), (P, P));
        assert_eq!(r.coordinator.as_ref().unwrap().actual_issuer_key, None);
    });
}

#[test]
fn issuer_key_input_faults_are_reported_in_their_own_dimensions() {
    // No issuer key at all.
    let mut trust = Trust::delegated();
    trust.issuer = None;
    trust.run(DELEGATED_TRANSPARENT, |r| {
        assert_eq!(
            dim(&r.issuer_signature),
            (S::Unestablished, "issuer_key_absent")
        );
        assert_eq!(r.acceptable_receipt_condition.status, S::Passed);
        assert_eq!(
            dim(&r.pser_prerequisites),
            (S::Unestablished, "named_prerequisite_unestablished")
        );
        assert_eq!(r.facts.delegation.context.issuer_key, None);
    });
    // A key type this entry point does not evaluate.
    Trust::delegated()
        .issuer(|k| {
            k.public_key = TsPublicKey::Unsupported {
                key_type: "P-256",
                bytes: &[4; 65],
            }
        })
        .run(DELEGATED_TRANSPARENT, |r| {
            assert_eq!(
                dim(&r.issuer_signature),
                (S::Unsupported, "issuer_key_type")
            );
            assert_eq!(
                dim(&r.pser_prerequisites),
                (S::Unsupported, "named_prerequisite_unsupported")
            );
            assert_eq!(r.facts.delegation.context.issuer_key, None);
        });
    // Declared key algorithm disagrees with the protected algorithm.
    Trust::delegated()
        .issuer(|k| k.algorithm = -7)
        .run(DELEGATED_TRANSPARENT, |r| {
            assert_eq!(
                dim(&r.issuer_signature),
                (S::Failed, "issuer_algorithm_key_mismatch")
            );
        });
    // Valid signature; the caller's binding names a different Issuer.
    Trust::new("https://issuer.example.test/other").run(DELEGATED_TRANSPARENT, |r| {
        assert_eq!(r.issuer_signature.status, S::Passed);
        assert_eq!(
            dim(&r.issuer_key_association),
            (
                S::Unestablished,
                "issuer_binding_provenance_missing_or_mismatched"
            )
        );
        assert_eq!(
            dim(&r.issuer_identity_trust),
            (S::Unestablished, "issuer_binding_unestablished")
        );
        assert_eq!(r.pser_prerequisites.status, S::Unestablished);
    });
    // Valid signature; binding provenance is not authenticated.
    for provenance in [
        BindingProvenance::Missing,
        BindingProvenance::Unauthenticated {
            origin: "copied from the statement",
        },
    ] {
        Trust::delegated()
            .issuer(|k| k.provenance = provenance)
            .run(DELEGATED_TRANSPARENT, |r| {
                assert_eq!(r.issuer_signature.status, S::Passed);
                assert_eq!(r.issuer_key_association.status, S::Unestablished);
                assert_eq!(r.pser_prerequisites.status, S::Unestablished);
            });
    }
    // Valid signature; the key is explicitly distrusted.
    Trust::delegated()
        .issuer(|k| k.explicitly_distrusted = true)
        .run(DELEGATED_TRANSPARENT, |r| {
            assert_eq!(r.issuer_signature.status, S::Passed);
            assert_eq!(
                dim(&r.issuer_identity_trust),
                (S::Failed, "issuer_key_explicitly_distrusted")
            );
            assert_eq!(r.pser_prerequisites.status, S::Failed);
        });
    // Valid signature; no validity evidence at the evaluation time.
    for edit in [
        (|k: &mut IssuerKeyInput<'static>| k.evaluation_time = None) as fn(&mut _),
        |k| k.evaluation_time = Some(200),
        |k| k.valid_until = None,
    ] {
        Trust::delegated()
            .issuer(edit)
            .run(DELEGATED_TRANSPARENT, |r| {
                assert_eq!(r.issuer_signature.status, S::Passed);
                assert_eq!(
                    dim(&r.issuer_identity_trust),
                    (S::Unestablished, "issuer_validity_not_established")
                );
                assert_eq!(r.pser_prerequisites.status, S::Unestablished);
            });
    }
}

#[test]
fn p_m_s_tampering_fails_the_signature_and_the_receipt_no_longer_includes() {
    let flip = |index: usize, find: &[u8]| {
        let mut p = parts(DELEGATED_TRANSPARENT);
        let V::Bytes(b) = &mut p[index] else { panic!() };
        let at = if find.is_empty() {
            0
        } else {
            b.windows(find.len()).position(|w| w == find).unwrap() + find.len() - 1
        };
        b[at] ^= 1;
        tagged(p)
    };
    // P: one character of the protected Issuer text.
    Trust::delegated().run(&flip(0, b"gap07-03"), |r| {
        assert_eq!(
            dim(&r.issuer_signature),
            (S::Failed, "issuer_signature_invalid")
        );
        assert_eq!(r.receipts()[0].ts_signature.status, S::Failed);
        assert_eq!(
            dim(&r.acceptable_receipt_condition),
            (S::Unestablished, "no_acceptable_receipt")
        );
        assert_eq!(r.pser_prerequisites.status, S::Failed);
        assert_ne!(r.candidate_entry(), Some(DELEGATED_CANDIDATE));
    });
    // M: one character of the payload. Chain hash and signature both fail,
    // each in its own dimension.
    Trust::delegated().run(&flip(2, b"patrol"), |r| {
        assert_eq!(
            dim(&r.issuer_signature),
            (S::Failed, "issuer_signature_invalid")
        );
        assert_eq!(dim(&r.payload), (S::Failed, "payload_validation"));
        assert_eq!(
            r.payload_error,
            Some(Error::Validation("chain.hash does not match payload"))
        );
        assert_eq!(r.receipts()[0].ts_signature.status, S::Failed);
        assert_eq!(r.acceptable_receipt_condition.status, S::Unestablished);
        assert_eq!(r.pser_prerequisites.status, S::Failed);
        blocked_facts(r);
    });
    // S: one bit of the signature.
    Trust::delegated().run(&flip(3, b""), |r| {
        assert_eq!(
            dim(&r.issuer_signature),
            (S::Failed, "issuer_signature_invalid")
        );
        assert_eq!((r.payload.status, r.headers.status), (P, P));
        assert_eq!(r.receipts()[0].ts_signature.status, S::Failed);
        assert_eq!(r.acceptable_receipt_condition.status, S::Unestablished);
        assert_eq!(r.pser_prerequisites.status, S::Failed);
        agrees_with_existing_predicate(r);
    });
}

// ---- Profile, content type and subject -----------------------------------

#[test]
fn earlier_profile_versions_are_unsupported_here_and_unchanged_elsewhere() {
    for spec in [SPEC_VERSION, SPEC_VERSION_06] {
        let input = testvectors::MINIMAL_VALID_PAYLOAD.replace(SPEC_VERSION, spec);
        let payload = Payload::from_json_for_production(input.as_bytes()).unwrap();
        let key = SigningKey::from_bytes(&[ISSUER_SEED; 32]);
        let produced = produce_ed25519(&payload, ISS_DIRECT, &key).unwrap();
        let statement = wrap_cose_sign1_tag18(&produced).unwrap();
        let statement = attach(&statement, vec![good(&statement)]);
        // The existing predicate still accepts it.
        assert_eq!(
            verify_ed25519(&statement, &key.verifying_key())
                .unwrap()
                .spec(),
            spec
        );
        Trust::direct().run(&statement, |r| {
            assert_eq!(
                dim(&r.profile_support),
                (
                    S::Unsupported,
                    "profile_version_not_supported_in_pser_entry_point"
                )
            );
            assert_eq!(
                dim(&r.payload),
                (S::Unsupported, "payload_profile_version_not_0_7")
            );
            assert_eq!(
                dim(&r.headers),
                (S::NotEvaluated, "prerequisite_not_established")
            );
            assert_eq!(r.issuer_signature.status, S::Passed);
            assert_eq!(r.acceptable_receipt_condition.status, S::Passed);
            assert_eq!(
                dim(&r.pser_prerequisites),
                (S::Unsupported, "named_prerequisite_unsupported")
            );
            assert_eq!(r.binding_mode, None);
            blocked_facts(r);
        });
    }
}

#[test]
fn wrong_profile_and_content_type_fail_the_header_dimension_only() {
    let mismatch = Error::Header("protected content_type does not match payload spec version");
    // A 0.7 payload under an earlier profile's content type, and under a
    // content type that is not this profile's at all.
    for content_type in [CONTENT_TYPE_06, CONTENT_TYPE, "application/json"] {
        let statement = semantic(DELEGATED, |p| {
            protected(p, |m| set(m, 3, V::Text(content_type.into())))
        });
        Trust::delegated().run(&statement, |r| {
            primitives_stand(r);
            assert_eq!(statuses(r), [P, P, P, P, S::Failed, P, P, P, P]);
            assert_eq!(dim(&r.headers), (S::Failed, "protected_header_rule"));
            assert_eq!(r.header_error.as_ref(), Some(&mismatch), "{content_type}");
            assert_eq!(
                dim(&r.pser_prerequisites),
                (S::Failed, "named_prerequisite_failed")
            );
            agrees_with_existing_predicate(r);
        });
    }
    // The software-site content type. The existing header parser admits a
    // second '/' only for the three PSER content types, so the reused
    // predicate rejects this one as a COSE envelope fault before any profile
    // comparison. The composed report carries that same error unchanged.
    let software = semantic(DELEGATED, |p| {
        protected(p, |m| set(m, 3, V::Text(SOFTWARE_SITE_CONTENT_TYPE.into())))
    });
    Trust::delegated().run(&software, |r| {
        primitives_stand(r);
        assert_eq!(statuses(r), [P, P, P, P, S::Failed, P, P, P, P]);
        assert_eq!(dim(&r.headers), (S::Failed, "cose_envelope_rule"));
        assert!(matches!(r.header_error, Some(Error::Cose(_))));
        assert_eq!(
            dim(&r.pser_prerequisites),
            (S::Failed, "named_prerequisite_failed")
        );
        agrees_with_existing_predicate(r);
    });
    // Content type absent, and of the wrong CBOR type.
    let absent = semantic(DELEGATED, |p| {
        protected(p, |m| m.retain(|(k, _)| *k != int(3)))
    });
    Trust::delegated().run(&absent, |r| {
        primitives_stand(r);
        assert_eq!(r.header_error.as_ref(), Some(&mismatch));
        agrees_with_existing_predicate(r);
    });
    let integer = semantic(DELEGATED, |p| protected(p, |m| set(m, 3, int(50))));
    Trust::delegated().run(&integer, |r| {
        primitives_stand(r);
        assert_eq!(
            r.header_error,
            Some(Error::Header("content_type must be a text string"))
        );
        assert_eq!(r.pser_prerequisites.status, S::Failed);
        agrees_with_existing_predicate(r);
    });
    // The profile content type restated in the unprotected map.
    let shadow = unprotected(
        DELEGATED_TRANSPARENT,
        3,
        V::Text("application/pser+json".into()),
    );
    Trust::delegated().run(&shadow, |r| {
        primitives_stand(r);
        assert_eq!(
            r.header_error,
            Some(Error::Header(
                "profile headers must not appear in the unprotected map"
            ))
        );
        assert_eq!(r.pser_prerequisites.status, S::Failed);
        agrees_with_existing_predicate(r);
    });
}

#[test]
fn wrong_subject_and_issuer_claims_fail_the_header_dimension_only() {
    let header = |edit: fn(&mut Vec<(V, V)>), base: &[u8]| {
        semantic(base, |p| protected(p, |m| edit(claims(m))))
    };
    // A different text subject.
    let other = header(|c| set(c, 2, V::Text("site:not-res-001".into())), DELEGATED);
    Trust::delegated().run(&other, |r| {
        primitives_stand(r);
        assert_eq!(statuses(r), [P, P, P, P, S::Failed, P, P, P, P]);
        assert_eq!(
            r.header_error,
            Some(Error::Header("CWT sub does not match site.id"))
        );
        assert_eq!(r.pser_prerequisites.status, S::Failed);
        // The Issuer text and binding mode are still readable, so the facts
        // are still reported; they do not turn the header failure around.
        assert_eq!(r.facts.delegation.outcome, IssuerFactOutcome::Undetermined);
        agrees_with_existing_predicate(r);
    });
    // The 0.5/0.6 byte-string subject is not coerced to text under 0.7.
    let bytes = header(|c| set(c, 2, V::Bytes(SITE.as_bytes().to_vec())), DELEGATED);
    Trust::delegated().run(&bytes, |r| {
        assert_eq!(r.issuer_signature.status, S::Passed);
        assert_eq!(
            r.header_error,
            Some(Error::Header("0.7 CWT sub must be text"))
        );
        assert_eq!(r.pser_prerequisites.status, S::Failed);
        // No exact Issuer text was established by the outer inspection.
        blocked_facts(r);
        agrees_with_existing_predicate(r);
    });
    // Subject absent.
    let missing = header(|c| c.retain(|(k, _)| *k != int(2)), DELEGATED);
    Trust::delegated().run(&missing, |r| {
        assert_eq!(r.issuer_signature.status, S::Passed);
        assert_eq!(r.header_error, Some(Error::Header("CWT sub is missing")));
        assert_eq!(r.pser_prerequisites.status, S::Failed);
        agrees_with_existing_predicate(r);
    });
    // Issuer text that is not an absolute URI.
    let relative = header(
        |c| set(c, 1, V::Text("issuer-without-scheme".into())),
        DELEGATED,
    );
    Trust::new("issuer-without-scheme").run(&relative, |r| {
        primitives_stand(r);
        assert_eq!(
            r.header_error,
            Some(Error::Header("0.7 CWT iss must be an absolute URI"))
        );
        assert_eq!(r.pser_prerequisites.status, S::Failed);
        agrees_with_existing_predicate(r);
    });
    // Direct-witness mode with an Issuer text that differs from witnessKey.
    let direct = header(
        |c| set(c, 1, V::Text("key:tee:res-001-witness-02".into())),
        DIRECT,
    );
    Trust::new("key:tee:res-001-witness-02").run(&direct, |r| {
        primitives_stand(r);
        assert_eq!(
            r.header_error,
            Some(Error::Header(
                "DIRECT_WITNESS witnessKey and CWT iss must be textually equal under wilder.pser/0.7"
            ))
        );
        assert_eq!(r.pser_prerequisites.status, S::Failed);
        agrees_with_existing_predicate(r);
    });
}

// ---- Payload -------------------------------------------------------------

#[test]
fn invalid_payload_fails_the_payload_dimension_and_a_valid_receipt_cannot_repair_it() {
    type Edit = fn(&mut serde_json::Value);
    let cases: [(Edit, bool, &str); 9] = [
        (
            |v| v["attestation"]["teeClass"] = "intel.sgx".into(),
            true,
            "0.7 teeClass is outside the exact six-value set",
        ),
        (
            |v| v["attestation"]["teeClass"] = "ARM.CCA".into(),
            true,
            "0.7 teeClass is outside the exact six-value set",
        ),
        (
            |v| v["chain"]["hash"] = format!("sha256:{}", "5".repeat(64)).into(),
            false,
            "chain.hash does not match payload",
        ),
        (
            |v| v["engagement"]["evidenceDigest"] = "sha256:xyz".into(),
            true,
            "digest must contain 64 lowercase hexadecimal digits",
        ),
        (
            |v| v["engagement"]["contentDigest"] = "md5:00".into(),
            true,
            "digest prefix must be sha256:",
        ),
        (
            |v| {
                v["engagement"]
                    .as_object_mut()
                    .unwrap()
                    .remove("contentDigest");
            },
            true,
            "0.7 requires explicit null or SHA-256 contentDigest",
        ),
        (
            |v| v["attestation"]["bindingMode"] = "SHARED_WITNESS".into(),
            true,
            "unrecognized attestation binding mode",
        ),
        (
            |v| v["ts"] = "2026-10-15T16:00:00Z".into(),
            true,
            "receipt-issuance timestamp is outside the attestation validity interval",
        ),
        (
            |v| v["spec"] = testvectors::WRONG_SPEC.into(),
            true,
            "unsupported spec version",
        ),
    ];
    for (edit, rehash, message) in cases {
        let statement = payload_edit(DELEGATED, rehash, edit);
        Trust::delegated().run(&statement, |r| {
            primitives_stand(r);
            assert_eq!(
                dim(&r.payload),
                (S::Failed, "payload_validation"),
                "{message}"
            );
            assert_eq!(r.payload.detail, message);
            assert_eq!(r.payload_error, Some(Error::Validation(message)));
            assert_eq!(
                dim(&r.profile_support),
                (S::NotEvaluated, "payload_profile_not_determined")
            );
            assert_eq!(
                dim(&r.headers),
                (S::NotEvaluated, "prerequisite_not_established")
            );
            assert_eq!(statuses(r), [P, P, NE, S::Failed, NE, P, P, P, P]);
            assert_eq!(
                dim(&r.pser_prerequisites),
                (S::Failed, "named_prerequisite_failed")
            );
            assert_eq!(r.binding_mode, None);
            blocked_facts(r);
            agrees_with_existing_predicate(r);
        });
    }
}

#[test]
fn non_canonical_and_non_json_payloads_fail_the_payload_dimension() {
    // Valid JSON for a valid payload, but not its JCS serialization.
    let spaced = semantic(DELEGATED, |p| {
        let mut bytes = bytes_of(&p[2]).clone();
        bytes.push(b' ');
        p[2] = V::Bytes(bytes);
    });
    Trust::delegated().run(&spaced, |r| {
        primitives_stand(r);
        assert_eq!(dim(&r.payload), (S::Failed, "payload_not_jcs_canonical"));
        assert_eq!(r.payload_error, Some(Error::NonCanonicalPayload));
        assert_eq!(r.pser_prerequisites.status, S::Failed);
        blocked_facts(r);
        agrees_with_existing_predicate(r);
    });
    // A duplicated member, an unknown member, and bytes that are not JSON.
    let duplicate = semantic(DELEGATED, |p| {
        let text = String::from_utf8(bytes_of(&p[2]).clone()).unwrap();
        p[2] = V::Bytes(
            text.replacen("{\"actor\"", "{\"spec\":\"wilder.pser/0.7\",\"actor\"", 1)
                .into_bytes(),
        );
    });
    let unknown = payload_edit(DELEGATED, true, |v| v["extra"] = true.into());
    let not_json = semantic(DELEGATED, |p| {
        p[2] = V::Bytes(b"not a pser payload".to_vec())
    });
    let empty = semantic(DELEGATED, |p| p[2] = V::Bytes(vec![]));
    for statement in [duplicate, unknown, not_json, empty] {
        Trust::delegated().run(&statement, |r| {
            primitives_stand(r);
            assert_eq!(dim(&r.payload), (S::Failed, "payload_json_or_data_model"));
            assert!(matches!(r.payload_error, Some(Error::Json(_))));
            assert_eq!(r.pser_prerequisites.status, S::Failed);
            blocked_facts(r);
            agrees_with_existing_predicate(r);
        });
    }
}

// ---- Receipts ------------------------------------------------------------

fn sole_receipt_does_not_qualify(
    trust: &Trust,
    receipt: Vec<u8>,
    check: impl FnOnce(&StatementReceiptOutcome),
) {
    let statement = attach(DELEGATED, vec![receipt.clone()]);
    trust.run(&statement, |r| {
        assert_eq!(statuses(r), [P, P, P, P, P, P, P, P, S::Unestablished]);
        assert_eq!(
            dim(&r.acceptable_receipt_condition),
            (S::Unestablished, "no_acceptable_receipt")
        );
        assert_eq!(
            dim(&r.pser_prerequisites),
            (S::Unestablished, "named_prerequisite_unestablished")
        );
        assert!(r.acceptable_receipt_indices().is_empty());
        assert_eq!(r.container(), ReceiptContainerState::Present);
        assert_eq!(r.receipts().len(), 1);
        // Original bytes and the failure are retained, not collapsed into absence.
        assert_eq!(r.receipts()[0].encoded_receipt, receipt);
        assert_ne!(
            r.receipts()[0].acceptable_for_registration.status,
            S::Passed
        );
        assert_eq!(r.candidate_entry(), Some(DELEGATED_CANDIDATE));
        check(&r.receipts()[0]);
        agrees_with_existing_predicate(r);
    });
}

#[test]
fn invalid_unsupported_and_untrusted_receipts_do_not_count() {
    let trust = Trust::delegated();
    // Invalid: Receipt signature bit flipped.
    sole_receipt_does_not_qualify(&trust, bad_signature(DELEGATED), |x| {
        assert_eq!(x.structure.status, S::Passed);
        assert_eq!(x.ts_signature.status, S::Failed);
        assert_eq!(x.proofs[0].ts_signature.code, "signature_did_not_verify");
    });
    // Invalid: a valid Receipt for a different statement's candidate entry.
    sole_receipt_does_not_qualify(&trust, good(DIRECT), |x| {
        assert_eq!(x.ts_signature.status, S::Failed);
        assert_eq!(x.inclusion.status, S::Unestablished);
    });
    // Invalid: inclusion path altered.
    let mut altered = parts(&good(DELEGATED));
    let V::Map(u) = &mut altered[1] else { panic!() };
    let V::Map(vdp) = &mut u[0].1 else { panic!() };
    let V::Array(proofs) = &mut vdp[0].1 else {
        panic!()
    };
    let V::Bytes(proof) = &mut proofs[0] else {
        panic!()
    };
    *proof.last_mut().unwrap() ^= 1;
    sole_receipt_does_not_qualify(&trust, tagged(altered), |x| {
        assert_eq!(x.ts_signature.status, S::Failed);
        assert_ne!(x.inclusion.status, S::Passed);
    });
    // Invalid: bytes that are not a Receipt, inside a well-formed container.
    sole_receipt_does_not_qualify(&trust, vec![0xff], |x| {
        assert_eq!(dim(&x.structure), (S::Failed, "invalid_cbor"));
        assert_eq!(x.claims, None);
    });
    // Unsupported: a verifiable data structure other than RFC9162_SHA256.
    sole_receipt_does_not_qualify(&trust, unsupported_vds(DELEGATED), |x| {
        assert_eq!(x.support.status, S::Unsupported);
        assert_eq!(x.ts_signature.status, S::NotEvaluated);
        assert_eq!(x.inclusion.status, S::NotEvaluated);
    });
    // Untrusted: no configured key for that service.
    sole_receipt_does_not_qualify(&trust, untrusted(DELEGATED), |x| {
        assert_eq!(x.ts_signature.status, S::Failed);
        assert_eq!(x.claims.as_ref().unwrap().issuer, TS_B);
    });
    // Untrusted: the key is configured, the service identity is not accepted.
    let mut known = Trust::delegated();
    known.rows.push(row(TS_B, SERVICE_B_KEY));
    sole_receipt_does_not_qualify(&known, untrusted(DELEGATED), |x| {
        assert_eq!(x.ts_signature.status, S::Passed);
        assert_eq!(x.inclusion.status, S::Passed);
        assert_eq!(x.ts_key_association.status, S::Passed);
        assert_eq!(
            dim(&x.ts_identity_trust),
            (S::Failed, "service_identity_not_accepted")
        );
    });
    // Untrusted: the key binding has no authenticated provenance.
    let mut unbound = Trust::delegated();
    unbound.rows[0].provenance = BindingProvenance::Unauthenticated {
        origin: "copied from the Receipt",
    };
    sole_receipt_does_not_qualify(&unbound, good(DELEGATED), |x| {
        assert_eq!(x.ts_signature.status, S::Passed);
        assert_eq!(x.inclusion.status, S::Passed);
        assert_eq!(
            dim(&x.ts_key_association),
            (S::Unestablished, "authenticated_binding_evidence_missing")
        );
    });
    // Untrusted: the service key is explicitly distrusted.
    let mut distrusted = Trust::delegated();
    distrusted.rows[0].explicitly_distrusted = true;
    sole_receipt_does_not_qualify(&distrusted, good(DELEGATED), |x| {
        assert_eq!(x.ts_signature.status, S::Passed);
        assert_eq!(
            dim(&x.ts_identity_trust),
            (S::Failed, "actual_key_explicitly_distrusted")
        );
    });
}

#[test]
fn a_qualifying_receipt_survives_a_parseable_non_qualifying_extra_in_both_orders() {
    let extras: [(&str, Vec<u8>); 5] = [
        ("bad signature", bad_signature(DELEGATED)),
        ("unsupported", unsupported_vds(DELEGATED)),
        ("untrusted", untrusted(DELEGATED)),
        ("other statement", good(DIRECT)),
        ("undecodable attachment", vec![0xff]),
    ];
    for (name, extra) in extras {
        for good_first in [true, false] {
            let list = if good_first {
                vec![RECEIPT_A.to_vec(), extra.clone()]
            } else {
                vec![extra.clone(), RECEIPT_A.to_vec()]
            };
            let good_index = usize::from(!good_first);
            let statement = attach(DELEGATED, list.clone());
            Trust::delegated().run(&statement, |r| {
                assert_eq!(statuses(r), [P; 9], "{name}");
                assert_eq!(
                    dim(&r.pser_prerequisites),
                    (S::Passed, PREREQUISITES_PASSED)
                );
                assert_eq!(r.acceptable_receipt_indices(), [good_index], "{name}");
                assert_eq!(r.receipts().len(), 2);
                for (index, outcome) in r.receipts().iter().enumerate() {
                    assert_eq!(outcome.index, index);
                    assert_eq!(outcome.encoded_receipt, list[index], "{name}");
                }
                // The extra's failure stays visible next to the good one.
                let other = &r.receipts()[1 - good_index];
                assert_ne!(other.acceptable_for_registration.status, S::Passed);
                assert!(
                    [&other.structure, &other.support, &other.ts_signature]
                        .iter()
                        .any(|f| f.status != S::Passed),
                    "{name}"
                );
                assert_eq!(r.candidate_entry(), Some(DELEGATED_CANDIDATE));
                assert_eq!(r.facts.service_affiliations.len(), 2);
                agrees_with_existing_predicate(r);
            });
        }
    }
}

#[test]
fn two_qualifying_receipts_from_two_trusted_services_are_both_reported() {
    let mut trust = Trust::delegated();
    trust.rows.push(row(TS_B, SERVICE_B_KEY));
    trust.accepted.push(TS_B);
    let statement = attach(DELEGATED, vec![RECEIPT_A.to_vec(), RECEIPT_B.to_vec()]);
    trust.run(&statement, |r| {
        assert_eq!(statuses(r), [P; 9]);
        assert_eq!(r.acceptable_receipt_indices(), [0, 1]);
        let identities: Vec<_> = r
            .facts
            .service_affiliations
            .iter()
            .map(|a| a.context.service_identity.as_deref())
            .collect();
        assert_eq!(identities, [Some(TS_A), Some(TS_B)]);
        for a in &r.facts.service_affiliations {
            assert_eq!(a.outcome, IssuerFactOutcome::Undetermined);
            assert_eq!(
                a.context.service_identifier_standing,
                Some(ServiceIdentifierStanding::AssociatedUnderCallerAssertedTrust)
            );
        }
    });
}

// ---- Outer structure and the attachment container ------------------------

fn structure_blocks(statement: &[u8], code: &'static str, container: ReceiptContainerState) {
    let trust = Trust::delegated();
    let reported = item(
        IssuerFactKind::DelegationCredential,
        statement,
        ISS_DELEGATED,
    );
    trust.with(statement, &[reported], |r| {
        assert_eq!(dim(&r.outer_structure), (S::Failed, code));
        assert_eq!(statuses(r), [P, S::Failed, NE, NE, NE, NE, NE, NE, NE]);
        assert_eq!(
            dim(&r.pser_prerequisites),
            (S::Failed, "named_prerequisite_failed")
        );
        assert_eq!(r.container(), container);
        assert!(r.receipts().is_empty());
        assert!(r.acceptable_receipt_indices().is_empty());
        assert_eq!(r.candidate_entry(), None);
        assert_eq!(r.statement_sha256, None);
        assert_eq!(r.binding_mode, None);
        // Facts are blocked, not assumed absent or resolved, and caller
        // metadata cannot bind to a context that was never established.
        blocked_facts(r);
        assert_eq!(
            r.facts.service_affiliation_scope,
            ServiceAffiliationScope::NotEvaluated
        );
        assert_eq!(
            r.facts.metadata[0].disposition,
            FactMetadataDisposition::ContextNotEvaluated
        );
    });
}

#[test]
fn malformed_enclosing_container_blocks_even_beside_a_qualifying_receipt() {
    use ReceiptContainerState::Malformed;
    let code = "receipt_container_malformed_or_limit";
    let container = |value: V| unprotected(DELEGATED, 394, value);
    // Not an array.
    structure_blocks(&container(V::Bytes(RECEIPT_A.to_vec())), code, Malformed);
    structure_blocks(&container(V::Map(vec![])), code, Malformed);
    // Empty array.
    structure_blocks(&container(V::Array(vec![])), code, Malformed);
    // A qualifying Receipt next to an element that is not a byte string.
    for list in [
        vec![V::Bytes(RECEIPT_A.to_vec()), V::Null],
        vec![V::Text("receipt".into()), V::Bytes(RECEIPT_A.to_vec())],
        vec![V::Bytes(RECEIPT_A.to_vec()), decode(RECEIPT_A)],
    ] {
        structure_blocks(&container(V::Array(list)), code, Malformed);
    }
    // More Receipts than the existing eight-Receipt ceiling.
    structure_blocks(
        &attach(DELEGATED, vec![RECEIPT_A.to_vec(); 9]),
        code,
        Malformed,
    );
    // The ceiling itself is still accepted.
    Trust::delegated().run(&attach(DELEGATED, vec![RECEIPT_A.to_vec(); 8]), |r| {
        assert_eq!(statuses(r), [P; 9]);
        assert_eq!(r.acceptable_receipt_indices().len(), 8);
        assert_eq!(r.facts.service_affiliations.len(), 8);
    });
}

#[test]
fn duplicate_claims_trailing_bytes_wrong_tag_and_detached_payload_block() {
    use ReceiptContainerState::NotExamined;
    // Duplicate claim inside the protected CWT claims map, re-signed.
    let duplicate_claim = semantic(DELEGATED, |p| {
        protected(p, |m| {
            claims(m).push((int(1), V::Text(ISS_DELEGATED.into())));
        })
    });
    structure_blocks(&duplicate_claim, "duplicate_key", NotExamined);
    // Duplicate protected-header label, re-signed.
    let duplicate_label = semantic(DELEGATED, |p| {
        protected(p, |m| m.push((int(3), V::Text(CONTENT_TYPE_07.into()))))
    });
    structure_blocks(&duplicate_label, "duplicate_key", NotExamined);
    // Duplicate unprotected label.
    let duplicate_container = unprotected(
        DELEGATED_TRANSPARENT,
        394,
        V::Array(vec![V::Bytes(RECEIPT_A.to_vec())]),
    );
    structure_blocks(&duplicate_container, "duplicate_key", NotExamined);
    // Trailing bytes after the one statement.
    let mut trailing = DELEGATED_TRANSPARENT.to_vec();
    trailing.push(0x00);
    structure_blocks(&trailing, "outer_cbor_preflight", NotExamined);
    // A tag other than 18, a nested tag 18, and no array at all.
    let inner = V::Array(parts(DELEGATED_TRANSPARENT));
    let wrong_tag = encode(&V::Tag(98, Box::new(inner.clone())));
    structure_blocks(&wrong_tag, "outer_shape", NotExamined);
    let nested = encode(&V::Tag(18, Box::new(V::Tag(18, Box::new(inner)))));
    structure_blocks(&nested, "outer_shape", NotExamined);
    structure_blocks(&encode(&V::Map(vec![])), "outer_shape", NotExamined);
    structure_blocks(&[], "outer_cbor_preflight", NotExamined);
    // Detached (null) payload.
    let mut detached = parts(DELEGATED_TRANSPARENT);
    detached[2] = V::Null;
    structure_blocks(&tagged(detached), "outer_shape", NotExamined);
    // Three and five elements.
    let mut short = parts(DELEGATED_TRANSPARENT);
    short.pop();
    structure_blocks(&tagged(short), "outer_shape", NotExamined);
    let mut long = parts(DELEGATED_TRANSPARENT);
    long.push(V::Null);
    structure_blocks(&tagged(long), "outer_shape", NotExamined);
    // The existing predicates reject the same inputs; nothing was loosened.
    for bytes in [&trailing, &wrong_tag, &nested] {
        assert!(derive_candidate_entry(bytes).is_err());
    }
}

#[test]
fn outer_policy_limits_block_and_cannot_be_raised() {
    let two = attach(DELEGATED, vec![RECEIPT_A.to_vec(), RECEIPT_B.to_vec()]);
    let mut tight = Trust::delegated();
    tight.policy.max_receipts = 1;
    tight.run(&two, |r| {
        assert_eq!(
            dim(&r.outer_structure),
            (S::Failed, "receipt_container_malformed_or_limit")
        );
        assert_eq!(r.pser_prerequisites.status, S::Failed);
    });
    let mut raised = Trust::delegated();
    raised.policy.max_receipts = 9;
    raised.run(DELEGATED_TRANSPARENT, |r| {
        assert_eq!(dim(&r.outer_structure), (S::Failed, "outer_policy_limit"));
        assert_eq!(r.pser_prerequisites.status, S::Failed);
    });
    let mut small = Trust::delegated();
    small.policy.max_statement_bytes = DELEGATED_TRANSPARENT.len() - 1;
    small.run(DELEGATED_TRANSPARENT, |r| {
        assert_eq!(dim(&r.outer_structure), (S::Failed, "outer_byte_limit"));
        assert_eq!(r.statement_sha256, None);
    });
}

// ---- Candidate invariance ------------------------------------------------

#[test]
fn candidate_entry_is_invariant_under_attachment_changes() {
    let mut trust = Trust::delegated();
    trust.rows.push(row(TS_B, SERVICE_B_KEY));
    trust.accepted.push(TS_B);
    let variants: Vec<Vec<u8>> = vec![
        DELEGATED.to_vec(),
        DELEGATED_TRANSPARENT.to_vec(),
        attach(DELEGATED, vec![RECEIPT_B.to_vec()]),
        attach(DELEGATED, vec![RECEIPT_A.to_vec(), RECEIPT_B.to_vec()]),
        attach(DELEGATED, vec![RECEIPT_B.to_vec(), RECEIPT_A.to_vec()]),
        attach(
            DELEGATED,
            vec![bad_signature(DELEGATED), RECEIPT_A.to_vec()],
        ),
        attach(DELEGATED, vec![vec![0xff], RECEIPT_A.to_vec()]),
        unprotected(DELEGATED_TRANSPARENT, 99, V::Text("unrelated".into())),
        encode(&V::Array(parts(DELEGATED_TRANSPARENT))),
    ];
    let mut digests = vec![];
    for statement in &variants {
        trust.run(statement, |r| {
            assert_eq!(r.candidate_entry(), Some(DELEGATED_CANDIDATE));
            assert_eq!(
                derive_candidate_entry(statement).unwrap(),
                DELEGATED_CANDIDATE
            );
            assert_eq!(r.issuer_signature.status, S::Passed);
            // Every Receipt made for this candidate still includes it.
            for receipt in r.receipts() {
                if [RECEIPT_A, RECEIPT_B].contains(&receipt.encoded_receipt.as_slice()) {
                    assert_eq!(receipt.inclusion.status, S::Passed);
                    assert_eq!(receipt.acceptable_for_registration.status, S::Passed);
                }
            }
            digests.push(r.statement_sha256.unwrap());
        });
    }
    // The fact context is bound to the exact presented bytes instead, so it
    // differs for every attachment change.
    for (i, digest) in digests.iter().enumerate() {
        assert!(!digests[..i].contains(digest));
    }
}

// ---- Trust origin --------------------------------------------------------

#[test]
fn local_simulation_never_establishes_registration() {
    // Simulated service trust only.
    let mut services = Trust::delegated();
    services.service_origin = TrustInputOrigin::LocalSimulation;
    services.run(DELEGATED_TRANSPARENT, |r| {
        let receipt = &r.receipts()[0];
        assert_eq!(receipt.ts_signature.status, S::Passed);
        assert_eq!(receipt.inclusion.status, S::Passed);
        assert_eq!(
            dim(&receipt.ts_identity_trust),
            (S::Passed, "local_simulation_conditional_trust_only")
        );
        assert_eq!(
            dim(&receipt.acceptable_for_registration),
            (
                S::Unestablished,
                "simulation_is_not_real_registration_evidence"
            )
        );
        assert_eq!(
            dim(&r.acceptable_receipt_condition),
            (S::Unestablished, "no_acceptable_receipt")
        );
        assert_eq!(statuses(r), [P, P, P, P, P, P, P, P, S::Unestablished]);
        assert_eq!(r.pser_prerequisites.status, S::Unestablished);
        assert_eq!(
            r.facts.service_affiliations[0]
                .context
                .service_identifier_standing,
            Some(ServiceIdentifierStanding::Unauthenticated)
        );
    });
    // Simulated issuer trust only.
    Trust::delegated()
        .issuer(|k| k.origin = TrustInputOrigin::LocalSimulation)
        .run(DELEGATED_TRANSPARENT, |r| {
            assert_eq!(r.issuer_signature.status, S::Passed);
            assert_eq!(
                dim(&r.issuer_identity_trust),
                (S::Unestablished, "issuer_local_simulation_only")
            );
            assert_eq!(r.acceptable_receipt_condition.status, S::Passed);
            assert_eq!(r.pser_prerequisites.status, S::Unestablished);
        });
    // Both simulated.
    let mut both = Trust::delegated().issuer(|k| k.origin = TrustInputOrigin::LocalSimulation);
    both.service_origin = TrustInputOrigin::LocalSimulation;
    both.run(DELEGATED_TRANSPARENT, |r| {
        assert_eq!(
            statuses(r),
            [P, P, P, P, P, P, P, S::Unestablished, S::Unestablished]
        );
        assert_eq!(r.pser_prerequisites.status, S::Unestablished);
        assert!(r.acceptable_receipt_indices().is_empty());
    });
}

// ---- Entry-point support -------------------------------------------------

#[test]
fn software_site_application_policy_is_unsupported_in_this_entry_point() {
    let application = StatementApplicationPolicy::SignedJsonSiteV1 {
        require_subject: false,
        require_all_receipts: false,
        require_authenticated_digest: false,
    };
    let mut trust = Trust::delegated();
    trust.application = application.clone();
    let reported = item(
        IssuerFactKind::DelegationCredential,
        DELEGATED_TRANSPARENT,
        ISS_DELEGATED,
    );
    // `with` cannot assert the coordinator invariants here: there is none.
    trust.with(DELEGATED_TRANSPARENT, &[reported], |r| {
        assert_eq!(
            dim(&r.entry_point),
            (
                S::Unsupported,
                "software_site_application_policy_not_supported_in_pser_entry_point"
            )
        );
        assert!(r.coordinator.is_none());
        assert_eq!(
            statuses(r),
            [S::Unsupported, NE, NE, NE, NE, NE, NE, NE, NE]
        );
        assert_eq!(
            dim(&r.pser_prerequisites),
            (S::Unsupported, "named_prerequisite_unsupported")
        );
        assert_eq!(r.container(), ReceiptContainerState::NotExamined);
        assert!(r.receipts().is_empty());
        assert_eq!(r.candidate_entry(), None);
        assert_eq!(r.statement_sha256, None);
        blocked_facts(r);
        assert_eq!(
            r.facts.metadata[0].disposition,
            FactMetadataDisposition::ContextNotEvaluated
        );
    });
    // The software policy itself and its existing caller API are unchanged:
    // called directly, it still evaluates and declines the PSER content type.
    let context = TsTrustContext {
        accepted_ts_identities: &[TS_A],
        associations: &[row(TS_A, SERVICE_A_KEY)],
        evaluation_time: Some(150),
        rotation_policy: Some(RotationPolicy::ValidAtEvaluationTimeV1),
        provisioned_by: Some("SYNTHETIC TEST ASSERTION"),
        origin: TrustInputOrigin::CallerAuthenticatedExternal,
    };
    let inputs = StatementVerificationInputs {
        issuer: trust.issuer.as_ref(),
        services: &context,
        expected_digest: None,
        subject: SubjectPolicy::None,
        application,
    };
    let existing = verify_transparent_statement(
        DELEGATED_TRANSPARENT,
        &inputs,
        &TransparentStatementPolicy::default(),
    );
    assert_eq!(
        dim(&existing.application_profile),
        (S::Unsupported, "application_declared_profile")
    );
    assert_eq!(
        dim(&existing.application_policy),
        (
            S::Unestablished,
            "software_application_prerequisite_unestablished"
        )
    );
    assert_eq!(existing.registration_evidence.status, S::Passed);
}

#[test]
fn other_issuer_algorithms_are_reported_unsupported_not_as_header_failures() {
    // ES256 declared in the protected header. No Ed25519 key can verify it,
    // and this entry point does not try.
    let declared = semantic(DELEGATED, |p| protected(p, |m| set(m, 1, int(-7))));
    Trust::delegated().run(&declared, |r| {
        assert_eq!(
            dim(&r.profile_support),
            (S::Unsupported, "issuer_algorithm")
        );
        assert_eq!(
            dim(&r.payload),
            (S::Passed, "payload_0_7_existing_validation")
        );
        assert_eq!(
            dim(&r.headers),
            (S::NotEvaluated, "blocked_by_issuer_algorithm_support")
        );
        assert_eq!(
            dim(&r.issuer_signature),
            (S::Unsupported, "issuer_algorithm")
        );
        assert_eq!(r.header_error, None);
        assert_eq!(r.acceptable_receipt_condition.status, S::Passed);
        assert_eq!(
            dim(&r.pser_prerequisites),
            (S::Unsupported, "named_prerequisite_unsupported")
        );
    });
    // No protected algorithm at all is a failure, not an unsupported choice.
    let absent = semantic(DELEGATED, |p| {
        protected(p, |m| m.retain(|(k, _)| *k != int(1)))
    });
    Trust::delegated().run(&absent, |r| {
        assert_eq!(
            dim(&r.profile_support),
            (S::Failed, "protected_algorithm_required")
        );
        assert_eq!(r.pser_prerequisites.status, S::Failed);
    });
    // A critical header this implementation does not understand.
    let critical = semantic(DELEGATED, |p| {
        protected(p, |m| {
            m.push((int(2), V::Array(vec![int(3)])));
        })
    });
    Trust::delegated().run(&critical, |r| {
        assert_eq!(
            dim(&r.profile_support),
            (S::Unsupported, "outer_critical_semantics")
        );
        assert_eq!(r.headers.status, S::NotEvaluated);
        assert_eq!(r.pser_prerequisites.status, S::Unsupported);
    });
}

#[cfg(feature = "es256")]
#[test]
fn a_real_es256_statement_is_unsupported_here_and_still_verifies_elsewhere() {
    let payload = Payload::from_json(bytes_of(&parts(DELEGATED)[2])).unwrap();
    let key = p256::ecdsa::SigningKey::from_bytes(&[0x47; 32].into()).unwrap();
    let produced = produce_es256(&payload, ISS_DELEGATED, &key).unwrap();
    let statement = wrap_cose_sign1_tag18(&produced).unwrap();
    let statement = attach(&statement, vec![good(&statement)]);
    assert_eq!(
        verify_es256(&statement, key.verifying_key()).unwrap(),
        payload
    );
    Trust::delegated().run(&statement, |r| {
        assert_eq!(
            dim(&r.profile_support),
            (S::Unsupported, "issuer_algorithm")
        );
        assert_eq!(
            dim(&r.issuer_signature),
            (S::Unsupported, "issuer_algorithm")
        );
        assert_eq!(r.headers.status, S::NotEvaluated);
        // The Receipt covers this statement's candidate entry and still verifies.
        assert_eq!(r.receipts()[0].inclusion.status, S::Passed);
        assert_eq!(r.acceptable_receipt_condition.status, S::Passed);
        assert_eq!(r.pser_prerequisites.status, S::Unsupported);
    });
}

// ---- Facts and metadata binding through this entry point -----------------

#[test]
fn facts_never_change_another_dimension_and_never_resolve() {
    let delegation = item(
        IssuerFactKind::DelegationCredential,
        DELEGATED_TRANSPARENT,
        ISS_DELEGATED,
    );
    let affiliation = CallerReportedFactFailure {
        kind: IssuerFactKind::ServiceAffiliationDisclosure,
        reason: IssuerFactFailureReason::RetrievedAbsent,
        attachment_index: Some(0),
        service_identity: Some(TS_A),
        ..delegation
    };
    let trust = Trust::delegated();
    let plain = trust.run(DELEGATED_TRANSPARENT, |r| {
        let d = &r.facts.delegation;
        assert_eq!(d.kind, IssuerFactKind::DelegationCredential);
        assert_eq!(d.applicability, IssuerFactApplicability::Applicable);
        assert_eq!(d.outcome, IssuerFactOutcome::Undetermined);
        assert_eq!(d.reason, Some(IssuerFactFailureReason::NotAttempted));
        assert_eq!(d.origin, Some(IssuerFactReasonOrigin::InternalNotAttempted));
        assert_eq!(d.context.issuer.as_deref(), Some(ISS_DELEGATED));
        assert_eq!(d.context.issuer_key, Some(ISSUER_KEY));
        assert_eq!(d.context.statement_sha256, r.statement_sha256);
        assert_eq!(
            (d.context.attachment_index, &d.context.service_identity),
            (None, &None)
        );
        let a = &r.facts.service_affiliations[0];
        assert_eq!(a.kind, IssuerFactKind::ServiceAffiliationDisclosure);
        assert_eq!(a.context.attachment_index, Some(0));
        assert_eq!(a.context.service_identity.as_deref(), Some(TS_A));
        assert_eq!(
            r.facts.metadata_input,
            FactMetadataInputStatus::NoneSupplied
        );
        // The payload's issuerAffiliation member states a different
        // relationship and is not what the affiliation fact reports.
        assert_eq!(
            payload_json(&parts(DELEGATED))["issuerAffiliation"],
            "NOT_DISCLOSED"
        );
        assert_eq!(a.code, "service_affiliation_undetermined_not_unaffiliated");
        (statuses(r), dim(&r.pser_prerequisites))
    });
    let reported = trust.with(DELEGATED_TRANSPARENT, &[delegation, affiliation], |r| {
        let d = &r.facts.delegation;
        assert_eq!(d.outcome, IssuerFactOutcome::Undetermined);
        assert_eq!(d.reason, Some(IssuerFactFailureReason::Unreachable));
        assert_eq!(
            d.origin,
            Some(IssuerFactReasonOrigin::CallerReportedFailure)
        );
        assert_eq!(d.applied_metadata_index, Some(0));
        let a = &r.facts.service_affiliations[0];
        assert_eq!(a.outcome, IssuerFactOutcome::Undetermined);
        assert_eq!(a.reason, Some(IssuerFactFailureReason::RetrievedAbsent));
        assert_eq!(a.applied_metadata_index, Some(1));
        assert_eq!(r.facts.metadata_input, FactMetadataInputStatus::AllApplied);
        (statuses(r), dim(&r.pser_prerequisites))
    });
    // Undetermined facts neither invalidate nor satisfy anything else.
    assert_eq!(plain, reported);
    assert_eq!(plain, ([P; 9], (S::Passed, PREREQUISITES_PASSED)));
}

#[test]
fn a_changed_payload_affiliation_member_does_not_move_the_affiliation_fact() {
    for value in [
        "THIRD_PARTY",
        "SITE_OWNER",
        "SITE_OWNER_AFFILIATE",
        "NOT_DISCLOSED",
    ] {
        let statement = payload_edit(DELEGATED, true, |v| v["issuerAffiliation"] = value.into());
        Trust::delegated().run(&statement, |r| {
            assert_eq!(statuses(r), [P; 9], "{value} {:?}", r.payload_error);
            let a = &r.facts.service_affiliations[0];
            assert_eq!(a.outcome, IssuerFactOutcome::Undetermined);
            assert_eq!(a.reason, Some(IssuerFactFailureReason::NotAttempted));
            assert_eq!(a.code, "service_affiliation_undetermined_not_unaffiliated");
        });
    }
}

#[test]
fn metadata_is_bound_to_the_exact_presented_bytes_issuer_text_and_supplied_key() {
    use FactMetadataDisposition as D;
    let trust = Trust::delegated();
    let exact = item(
        IssuerFactKind::DelegationCredential,
        DELEGATED_TRANSPARENT,
        ISS_DELEGATED,
    );
    let disposition = |statement: &[u8], trust: &Trust, reported: CallerReportedFactFailure<'_>| {
        trust.with(statement, &[reported], |r| {
            let finding = r.facts.metadata[0];
            if finding.disposition != D::Applied {
                // A rejected item never moves the fact off the internal default.
                assert_eq!(r.facts.delegation.applied_metadata_index, None);
                assert_ne!(
                    r.facts.delegation.origin,
                    Some(IssuerFactReasonOrigin::CallerReportedFailure)
                );
                assert_eq!(
                    r.facts.metadata_input,
                    FactMetadataInputStatus::SomeRejected
                );
            }
            (finding.disposition, finding.code)
        })
    };
    assert_eq!(
        disposition(DELEGATED_TRANSPARENT, &trust, exact),
        (
            D::Applied,
            "caller_reported_failure_applied_not_authenticated"
        )
    );
    // The same item against the same statement with one more attachment, with
    // the Receipt removed, in the untagged encoding, or bound to the
    // candidate entry instead of the presented bytes.
    let other_bytes = [
        attach(DELEGATED, vec![RECEIPT_A.to_vec(), RECEIPT_B.to_vec()]),
        DELEGATED.to_vec(),
        encode(&V::Array(parts(DELEGATED_TRANSPARENT))),
    ];
    for statement in &other_bytes {
        assert_eq!(
            disposition(statement, &trust, exact),
            (D::Mismatched, "statement_sha256_mismatch")
        );
    }
    let over_candidate = CallerReportedFactFailure {
        statement_sha256: Sha256::digest(DELEGATED_CANDIDATE).into(),
        ..exact
    };
    assert_eq!(
        disposition(DELEGATED_TRANSPARENT, &trust, over_candidate),
        (D::Mismatched, "statement_sha256_mismatch")
    );
    // Issuer text is compared exactly: no case folding, no normalization.
    for issuer in [
        "https://ISSUER.example.test/gap07-03",
        "https://issuer.example.test/gap07-03/",
        "https://issuer.example.test/gap07-03 ",
        "",
    ] {
        let reported = CallerReportedFactFailure { issuer, ..exact };
        assert_eq!(
            disposition(DELEGATED_TRANSPARENT, &trust, reported),
            (D::Mismatched, "issuer_text_mismatch"),
            "{issuer:?}"
        );
    }
    // A cached report made for one signing key does not survive a different
    // key being supplied to the call.
    let rotated = Trust::delegated().issuer(|k| k.public_key = TsPublicKey::Ed25519(SERVICE_B_KEY));
    assert_eq!(
        disposition(DELEGATED_TRANSPARENT, &rotated, exact),
        (D::Mismatched, "issuer_key_mismatch")
    );
    let mut keyless = Trust::delegated();
    keyless.issuer = None;
    assert_eq!(
        disposition(DELEGATED_TRANSPARENT, &keyless, exact),
        (D::Mismatched, "issuer_key_not_supplied_to_this_call")
    );
    // Over-long text is an input fault before any comparison.
    let long = "a".repeat(8193);
    let reported = CallerReportedFactFailure {
        issuer: &long,
        ..exact
    };
    assert_eq!(
        disposition(DELEGATED_TRANSPARENT, &trust, reported),
        (D::Malformed, "fact_metadata_text_limit")
    );
    let reported = CallerReportedFactFailure {
        kind: IssuerFactKind::ServiceAffiliationDisclosure,
        attachment_index: Some(0),
        service_identity: Some(&long),
        ..exact
    };
    assert_eq!(
        disposition(DELEGATED_TRANSPARENT, &trust, reported),
        (D::Malformed, "fact_metadata_text_limit")
    );
    // Service-identity text is compared exactly too.
    for service in [
        "https://TS-A.example.test",
        "https://ts-a.example.test/",
        TS_B,
    ] {
        let reported = CallerReportedFactFailure {
            kind: IssuerFactKind::ServiceAffiliationDisclosure,
            attachment_index: Some(0),
            service_identity: Some(service),
            ..exact
        };
        assert_eq!(
            disposition(DELEGATED_TRANSPARENT, &trust, reported),
            (D::Mismatched, "service_identity_mismatch"),
            "{service}"
        );
    }
}

#[test]
fn metadata_binds_even_when_the_signature_fails_and_changes_nothing_else() {
    // Key trust and signature findings are retained separately from facts: a
    // caller-reported failure bound to the supplied key is recorded while the
    // signature dimension still says the signature did not verify.
    let wrong = Trust::delegated().issuer(|k| k.public_key = TsPublicKey::Ed25519(SERVICE_A_KEY));
    let reported = CallerReportedFactFailure {
        issuer_key: SERVICE_A_KEY,
        ..item(
            IssuerFactKind::DelegationCredential,
            DELEGATED_TRANSPARENT,
            ISS_DELEGATED,
        )
    };
    wrong.with(DELEGATED_TRANSPARENT, &[reported], |r| {
        assert_eq!(
            dim(&r.issuer_signature),
            (S::Failed, "issuer_signature_invalid")
        );
        assert_eq!(r.pser_prerequisites.status, S::Failed);
        assert_eq!(r.facts.delegation.outcome, IssuerFactOutcome::Undetermined);
        assert_eq!(
            r.facts.delegation.origin,
            Some(IssuerFactReasonOrigin::CallerReportedFailure)
        );
        assert_eq!(r.facts.delegation.context.issuer_key, Some(SERVICE_A_KEY));
    });
}

#[test]
fn metadata_item_count_is_bounded_and_excess_applies_nothing() {
    let exact = item(
        IssuerFactKind::DelegationCredential,
        DELEGATED_TRANSPARENT,
        ISS_DELEGATED,
    );
    assert_eq!(MAX_FACT_METADATA_ITEMS, 9);
    let trust = Trust::delegated();
    for supplied in [3, 9, 10, 500] {
        trust.with(DELEGATED_TRANSPARENT, &vec![exact; supplied], |r| {
            assert_eq!(r.facts.metadata_items_supplied, supplied);
            assert_eq!(
                r.facts.metadata.len(),
                supplied.min(MAX_FACT_METADATA_ITEMS)
            );
            assert_eq!(
                r.facts.metadata_input,
                FactMetadataInputStatus::ExcessRejected
            );
            for (index, finding) in r.facts.metadata.iter().enumerate() {
                assert_eq!(finding.metadata_index, index);
                assert_eq!(finding.disposition, FactMetadataDisposition::Excess);
                assert_eq!(finding.code, "excess_fact_metadata_items");
            }
            assert_eq!(
                r.facts.delegation.origin,
                Some(IssuerFactReasonOrigin::InternalNotAttempted)
            );
            assert_eq!(statuses(r), [P; 9]);
        });
    }
    // Eight Receipts: one delegation item plus eight affiliation items fit.
    let statement = attach(DELEGATED, vec![RECEIPT_A.to_vec(); 8]);
    let delegation = item(
        IssuerFactKind::DelegationCredential,
        &statement,
        ISS_DELEGATED,
    );
    let mut items = vec![delegation];
    items.extend((0..8).map(|index| CallerReportedFactFailure {
        kind: IssuerFactKind::ServiceAffiliationDisclosure,
        attachment_index: Some(index),
        service_identity: Some(TS_A),
        ..delegation
    }));
    trust.with(&statement, &items, |r| {
        assert_eq!(r.facts.metadata_input, FactMetadataInputStatus::AllApplied);
        assert_eq!(r.facts.metadata.len(), 9);
        for (index, a) in r.facts.service_affiliations.iter().enumerate() {
            assert_eq!(a.applied_metadata_index, Some(index + 1));
            assert_eq!(a.context.attachment_index, Some(index));
        }
    });
}

#[test]
fn direct_witness_delegation_is_not_applicable_and_asserts_no_ownership() {
    Trust::direct().run(DIRECT_TRANSPARENT, |r| {
        assert_eq!(statuses(r), [P; 9]);
        assert_eq!(r.binding_mode, Some(BindingMode::DirectWitness));
        let d = &r.facts.delegation;
        assert_eq!(d.applicability, IssuerFactApplicability::NotApplicable);
        assert_eq!(d.outcome, IssuerFactOutcome::NotApplicable);
        assert_eq!((d.reason, d.origin), (None, None));
        assert_eq!(
            d.code,
            "direct_witness_delegation_not_applicable_not_ownership_or_hardware_assurance"
        );
        // Not applicable is not assurance: hardware stays unevaluated and
        // whole-profile assurance stays unestablished (asserted in `with`).
        assert_eq!(r.hardware_appraisal.status, S::NotEvaluated);
        assert_eq!(
            r.facts.service_affiliations[0].outcome,
            IssuerFactOutcome::Undetermined
        );
    });
}
