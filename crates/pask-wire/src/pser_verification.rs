// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Wilder Management Inc. (d/b/a Wilder Robotics) <rob@wilder-robotics.com>
// See LICENSING.md in the workspace root.

//! One unsigned, offline report for a presented `wilder.pser/0.7` Ed25519
//! statement.
//!
//! [`verify_pser_statement`] composes checks this crate already implements,
//! on the same original presented bytes: the bounded
//! [`verify_transparent_statement`] coordinator, the payload validator, and
//! the header rules used by [`crate::verify_ed25519`]. It adds two things:
//! separately named PSER prerequisites, and visible findings for the two
//! Issuer-published facts of the profile's fact-resolution section (the
//! delegation credential and the Transparency Service affiliation
//! disclosure).
//!
//! What the report is not:
//!
//! - It is not signed, not a serialized fact or trust format, and not an
//!   acceptance decision. No field is a global passed, conforming, or
//!   accepted badge. [`PserVerificationReport::whole_profile_assurance`] is
//!   never `Passed`.
//! - It performs no retrieval, no network access, no caching, and reads no
//!   clock. A fact is never resolved here. The fact types have no value for
//!   resolved, authorized, affiliated, or unaffiliated.
//! - It does not apply the software-site application policy. That input must
//!   be [`StatementApplicationPolicy::None`]; any other value is reported as
//!   unsupported in this entry point and nothing else is evaluated.
//! - `Passed` trust dimensions are conditional on explicit caller
//!   assertions. `LocalSimulation` inputs never establish registration.
//! - It does not appraise hardware and does not evaluate the transmission
//!   form: like the coordinator it reads one tag-18 wrapper or the untagged
//!   local producer encoding.
//!
//! Existing functions and Receipt predicates are called, not changed.

use alloc::{string::String, vec, vec::Vec};
use sha2::{Digest, Sha256};

use crate::{
    BindingMode, Error, InspectionFinding as Finding, InspectionStatus as Status, Payload,
    ReceiptContainerState, SPEC_VERSION_07, StatementApplicationPolicy, StatementReceiptOutcome,
    StatementVerificationInputs, TransparentStatementPolicy, TransparentStatementReport,
    TsPublicKey, envelope::check_ed25519_profile_headers, verify_transparent_statement,
};

/// Identifier of the reporting convention implemented by this module.
pub const PSER_REPORT_POLICY_ID: &str = "pask-gap07-03-pser-offline-report/1";

/// Most caller-reported fact items examined in one call: one delegation item
/// plus one per attachment under the existing eight-Receipt ceiling.
pub const MAX_FACT_METADATA_ITEMS: usize = 9;

/// Same text ceiling the coordinator applies to caller-supplied identifiers.
const MAX_TEXT_BYTES: usize = 8192;

const DETAIL: &str = "Only the named dimension of this unsigned offline report under the explicit caller inputs; not conformance or acceptance.";

fn finding(status: Status, code: &'static str) -> Finding {
    finding_with(status, code, DETAIL)
}
fn finding_with(status: Status, code: &'static str, detail: &'static str) -> Finding {
    Finding {
        status,
        code,
        detail,
        evidence_refs: vec!["exact_statement_and_explicit_caller_inputs"],
    }
}
fn blocked() -> Finding {
    finding(Status::NotEvaluated, "prerequisite_not_established")
}
fn ok(finding: &Finding) -> bool {
    finding.status == Status::Passed
}

/// The two Issuer-published fact kinds. The set is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuerFactKind {
    /// Delegation credential that would authorize a delegated-witness
    /// Issuer key.
    DelegationCredential,
    /// Disclosure of an affiliation between the Issuer and one Transparency
    /// Service. This is not the payload `issuerAffiliation` member, which
    /// states a different relationship (Issuer and Site Owner). Neither is
    /// inferred from the other.
    ServiceAffiliationDisclosure,
}

/// Closed reasons a fact did not resolve. There is no success value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuerFactFailureReason {
    /// No resolution was attempted. This is the internal default. It is
    /// never reported as absent.
    NotAttempted,
    /// The caller reports that the fact's location could not be reached.
    Unreachable,
    /// The caller reports that a retrieval completed and found no fact.
    /// Distinct from [`Self::NotAttempted`] and from an unreachable location.
    RetrievedAbsent,
    /// The caller reports that something was retrieved and could not be read.
    Unreadable,
}

/// Whether a fact kind applies to this presented statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuerFactApplicability {
    Applicable,
    /// The fact kind does not arise for this statement. This is not a
    /// finding about key ownership or hardware.
    NotApplicable,
    /// The context needed to decide could not be parsed. Blocked; never
    /// assumed absent or resolved.
    NotEvaluated,
}

/// Outcome of one fact. Separate from [`crate::InspectionStatus`]: it has no
/// passed, resolved, authorized, affiliated, or unaffiliated value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuerFactOutcome {
    /// The fact did not resolve. A third outcome, not either answer.
    Undetermined,
    NotApplicable,
    /// Blocked by unparseable context.
    NotEvaluated,
}

/// Where the recorded reason came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuerFactReasonOrigin {
    /// This library attempted nothing and says so.
    InternalNotAttempted,
    /// A caller-reported failure bound to this call's context. This library
    /// performed no retrieval and did not authenticate the report.
    CallerReportedFailure,
}

/// Standing of a service identifier decoded from an attached Receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceIdentifierStanding {
    /// Receipt-controlled text only.
    Unauthenticated,
    /// That Receipt's separate key-association and service-trust checks
    /// passed under explicit caller trust inputs. A conditional caller
    /// assertion, not independent authentication, and not a statement about
    /// affiliation.
    AssociatedUnderCallerAssertedTrust,
}

/// What a fact finding is bound to in this call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerFactContext {
    /// SHA-256 of the exact presented statement bytes, attachments included.
    /// `None` when the outer structure was not established.
    pub statement_sha256: Option<[u8; 32]>,
    /// Exact protected Issuer text. Unauthenticated decoded text.
    pub issuer: Option<String>,
    /// Ed25519 issuer-key bytes supplied to this call. `None` when no
    /// Ed25519 issuer key was supplied. Whether a signature verified under
    /// it is reported separately.
    pub issuer_key: Option<[u8; 32]>,
    /// Attachment index, for the affiliation kind only.
    pub attachment_index: Option<usize>,
    /// Exact service-identity text decoded from that attachment.
    pub service_identity: Option<String>,
    pub service_identifier_standing: Option<ServiceIdentifierStanding>,
}

/// One per-fact finding. Unsigned and not a serialized format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerFactFinding {
    pub kind: IssuerFactKind,
    pub applicability: IssuerFactApplicability,
    pub outcome: IssuerFactOutcome,
    /// Present exactly when the outcome is `Undetermined`.
    pub reason: Option<IssuerFactFailureReason>,
    /// Present exactly when the outcome is `Undetermined`.
    pub origin: Option<IssuerFactReasonOrigin>,
    pub context: IssuerFactContext,
    pub code: &'static str,
    /// Index into the caller-supplied slice of the one item that was applied.
    pub applied_metadata_index: Option<usize>,
}

/// Optional failure-only caller input. It can report that resolution of one
/// fact failed. It cannot report success: no field or value expresses a
/// resolved, authorized, or unaffiliated fact.
///
/// Every binding field must equal this call's context exactly, with no
/// normalization. This is an in-memory argument, not a serialized fact or
/// trust format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallerReportedFactFailure<'a> {
    pub kind: IssuerFactKind,
    pub reason: IssuerFactFailureReason,
    /// SHA-256 of the exact presented statement bytes.
    pub statement_sha256: [u8; 32],
    /// Exact protected Issuer text.
    pub issuer: &'a str,
    /// The Ed25519 issuer-key bytes supplied to the same call.
    pub issuer_key: [u8; 32],
    /// Required for the affiliation kind; must be absent for delegation.
    pub attachment_index: Option<usize>,
    /// Required for the affiliation kind; must be absent for delegation.
    pub service_identity: Option<&'a str>,
}

/// What happened to one caller-reported item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactMetadataDisposition {
    /// Bound to exactly one applicable fact and recorded as its reason.
    Applied,
    /// A binding field differs from this call's context.
    Mismatched,
    /// More than one item bound to the same fact. None of them is applied.
    Duplicate,
    /// More items than this call can bind. None is applied.
    Excess,
    /// Bound to a fact that is not applicable in this call.
    FactNotApplicable,
    /// Bound to a fact whose context is blocked.
    ContextNotEvaluated,
    /// Wrong shape for its fact kind, or over the text limit.
    Malformed,
}

/// Explicit metadata-input finding for one caller-reported item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FactMetadataFinding {
    pub metadata_index: usize,
    pub kind: IssuerFactKind,
    pub disposition: FactMetadataDisposition,
    pub code: &'static str,
}

/// Summary of the caller-reported items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactMetadataInputStatus {
    NoneSupplied,
    AllApplied,
    SomeRejected,
    ExcessRejected,
}

/// Why the affiliation list has the entries it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceAffiliationScope {
    /// One finding per attached Receipt, in attachment order.
    PerAttachedReceipt,
    /// The statement carries no Receipt. No affiliation finding exists, and
    /// nothing about affiliation is inferred from that.
    NoAttachedReceipts,
    /// The attachment container was not examined.
    NotEvaluated,
}

/// Findings for the two Issuer-published facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerFactReport {
    /// Exactly one delegation finding.
    pub delegation: IssuerFactFinding,
    pub service_affiliation_scope: ServiceAffiliationScope,
    /// One finding per attached Receipt, at most eight.
    pub service_affiliations: Vec<IssuerFactFinding>,
    pub metadata_input: FactMetadataInputStatus,
    /// Number of items the caller supplied.
    pub metadata_items_supplied: usize,
    /// One finding per examined item, at most [`MAX_FACT_METADATA_ITEMS`].
    pub metadata: Vec<FactMetadataFinding>,
}

/// Separately reported dimensions for one presented statement.
#[derive(Debug)]
pub struct PserVerificationReport<'a> {
    /// The exact presented bytes. Never replaced, re-signed, or reattached.
    pub encoded_statement: &'a [u8],
    pub policy_id: &'static str,
    /// SHA-256 of the exact presented bytes, once the outer structure and
    /// its byte limit were established.
    pub statement_sha256: Option<[u8; 32]>,
    /// Whether the request is one this entry point evaluates. A non-`None`
    /// application-policy input is `Unsupported` here.
    pub entry_point: Finding,
    /// The unchanged coordinator's full report for the same bytes, with
    /// every original Receipt and every failure. `None` only when the
    /// request was unsupported.
    pub coordinator: Option<TransparentStatementReport<'a>>,
    /// Outer COSE and attachment-container structure.
    pub outer_structure: Finding,
    /// `wilder.pser/0.7` with an Ed25519 issuer signature. Other profile
    /// versions and algorithms are reported as unsupported here only.
    pub profile_support: Finding,
    /// Existing payload validation.
    pub payload: Finding,
    /// The original payload error, when payload validation failed.
    pub payload_error: Option<Error>,
    /// Binding mode stated by a validated 0.7 payload. Payload text, not a
    /// finding about key ownership or hardware.
    pub binding_mode: Option<BindingMode>,
    /// Existing protected-header rules.
    pub headers: Finding,
    /// The original header error, when a header rule failed.
    pub header_error: Option<Error>,
    /// Issuer signature over the exact bytes under the supplied key.
    pub issuer_signature: Finding,
    pub issuer_key_association: Finding,
    pub issuer_identity_trust: Finding,
    /// At least one attached Receipt is acceptable under the caller's
    /// service trust inputs. A Receipt-only condition: it stays as computed
    /// when a separate statement check fails.
    pub acceptable_receipt_condition: Finding,
    /// The named PSER prerequisites combined. `Passed` means only that the
    /// listed prerequisites were established under caller assertions. It is
    /// not registration with an external party, not delegation
    /// authorization, not conformance, and not acceptance. The facts and
    /// whole-profile assurance are reported separately.
    pub pser_prerequisites: Finding,
    pub facts: IssuerFactReport,
    /// Always `NotEvaluated`.
    pub hardware_appraisal: Finding,
    /// Always `Unestablished`: obligations outside this report remain
    /// unestablished.
    pub whole_profile_assurance: Finding,
}

impl PserVerificationReport<'_> {
    /// Names of the dimensions combined into
    /// [`Self::pser_prerequisites`], in evaluation order.
    pub const PREREQUISITE_NAMES: [&'static str; 9] = [
        "entry_point",
        "outer_structure",
        "profile_support",
        "payload",
        "headers",
        "issuer_signature",
        "issuer_key_association",
        "issuer_identity_trust",
        "acceptable_receipt_condition",
    ];

    /// Per-Receipt findings with the original encoded bytes, in attachment
    /// order. Empty when no Receipt was examined.
    #[must_use]
    pub fn receipts(&self) -> &[StatementReceiptOutcome] {
        self.coordinator
            .as_ref()
            .map_or(&[], |c| c.receipts.as_slice())
    }

    /// Indices of Receipts acceptable under the caller's trust inputs.
    #[must_use]
    pub fn acceptable_receipt_indices(&self) -> &[usize] {
        self.coordinator
            .as_ref()
            .map_or(&[], |c| c.acceptable_receipt_indices.as_slice())
    }

    /// Candidate entry derived from the presented bytes.
    #[must_use]
    pub fn candidate_entry(&self) -> Option<&[u8]> {
        self.coordinator
            .as_ref()
            .and_then(|c| c.candidate_entry.as_deref())
    }

    /// State of the enclosing attachment container.
    #[must_use]
    pub fn container(&self) -> ReceiptContainerState {
        self.coordinator
            .as_ref()
            .map_or(ReceiptContainerState::NotExamined, |c| c.outer.container)
    }

    fn prerequisites(&self) -> [&Finding; 9] {
        [
            &self.entry_point,
            &self.outer_structure,
            &self.profile_support,
            &self.payload,
            &self.headers,
            &self.issuer_signature,
            &self.issuer_key_association,
            &self.issuer_identity_trust,
            &self.acceptable_receipt_condition,
        ]
    }
}

/// Reports, dimension by dimension, what the implemented offline checks
/// establish for one presented `wilder.pser/0.7` Ed25519 statement.
///
/// `statement` is passed unchanged to every check. `inputs` are the existing
/// explicit issuer and service trust inputs; `inputs.application` must be
/// [`StatementApplicationPolicy::None`]. `fact_failures` is optional
/// failure-only caller metadata; pass an empty slice when there is none.
///
/// A valid Receipt does not repair a failed statement check, and a failed
/// statement check does not erase a valid Receipt finding. An undetermined
/// fact changes no other dimension. The return value carries no acceptance
/// decision.
#[must_use]
pub fn verify_pser_statement<'a>(
    statement: &'a [u8],
    inputs: &'a StatementVerificationInputs<'a>,
    fact_failures: &[CallerReportedFactFailure<'_>],
    policy: &TransparentStatementPolicy,
) -> PserVerificationReport<'a> {
    let mut report = PserVerificationReport {
        encoded_statement: statement,
        policy_id: PSER_REPORT_POLICY_ID,
        statement_sha256: None,
        entry_point: finding(Status::Passed, "application_policy_input_none"),
        coordinator: None,
        outer_structure: blocked(),
        profile_support: blocked(),
        payload: blocked(),
        payload_error: None,
        binding_mode: None,
        headers: blocked(),
        header_error: None,
        issuer_signature: blocked(),
        issuer_key_association: blocked(),
        issuer_identity_trust: blocked(),
        acceptable_receipt_condition: blocked(),
        pser_prerequisites: blocked(),
        facts: IssuerFactReport {
            delegation: fact_blocked(
                IssuerFactKind::DelegationCredential,
                empty_context(),
                "fact_context_not_parseable_blocked",
            ),
            service_affiliation_scope: ServiceAffiliationScope::NotEvaluated,
            service_affiliations: Vec::new(),
            metadata_input: FactMetadataInputStatus::NoneSupplied,
            metadata_items_supplied: fact_failures.len(),
            metadata: Vec::new(),
        },
        hardware_appraisal: finding(Status::NotEvaluated, "hardware_not_implemented"),
        whole_profile_assurance: finding(
            Status::Unestablished,
            "whole_profile_obligations_remain_unestablished",
        ),
    };
    if matches!(inputs.application, StatementApplicationPolicy::None) {
        // The same original bytes go to the unchanged coordinator, which
        // hands those same bytes to every Receipt check.
        let coordinator = verify_transparent_statement(statement, inputs, policy);
        evaluate(&mut report, &coordinator, inputs);
        report.coordinator = Some(coordinator);
    } else {
        report.entry_point = finding(
            Status::Unsupported,
            "software_site_application_policy_not_supported_in_pser_entry_point",
        );
    }
    apply_fact_metadata(&mut report.facts, fact_failures);
    report.pser_prerequisites = combine(&report.prerequisites());
    report
}

fn evaluate<'a>(
    report: &mut PserVerificationReport<'a>,
    c: &TransparentStatementReport<'a>,
    inputs: &StatementVerificationInputs<'_>,
) {
    report.outer_structure = [
        &c.outer.structure,
        &c.outer.selected_policy,
        &c.candidate_derivation,
    ]
    .into_iter()
    .find(|finding| !ok(finding))
    .unwrap_or(&c.outer.structure)
    .clone();
    if !ok(&report.outer_structure) {
        return;
    }
    report.statement_sha256 = Some(Sha256::digest(report.encoded_statement).into());
    report.issuer_signature = c.issuer_signature.clone();
    report.issuer_key_association = c.issuer_key_association.clone();
    report.issuer_identity_trust = c.issuer_identity_trust.clone();
    report.acceptable_receipt_condition = c.registration_evidence.clone();

    let algorithm = &c.outer.support;
    let payload = c
        .outer
        .payload_bytes
        .as_deref()
        .map(Payload::parse_canonical);
    let mut validated_07 = None;
    match payload {
        None => {}
        Some(Err(error)) => {
            report.payload = payload_failure(&error);
            report.payload_error = Some(error);
            report.profile_support = if ok(algorithm) {
                finding(Status::NotEvaluated, "payload_profile_not_determined")
            } else {
                algorithm.clone()
            };
        }
        Some(Ok(payload)) if payload.spec() != SPEC_VERSION_07 => {
            report.payload = finding(Status::Unsupported, "payload_profile_version_not_0_7");
            report.profile_support = if ok(algorithm) {
                finding(
                    Status::Unsupported,
                    "profile_version_not_supported_in_pser_entry_point",
                )
            } else {
                algorithm.clone()
            };
        }
        Some(Ok(payload)) => {
            report.payload = finding(Status::Passed, "payload_0_7_existing_validation");
            report.binding_mode = Some(payload.attestation_binding_mode().clone());
            if ok(algorithm) {
                report.profile_support = finding(Status::Passed, "pser_0_7_ed25519_supported");
                match check_ed25519_profile_headers(report.encoded_statement, &payload) {
                    Ok(()) => {
                        report.headers = finding(Status::Passed, "headers_0_7_existing_validation");
                    }
                    Err(error) => {
                        report.headers = header_failure(&error);
                        report.header_error = Some(error);
                    }
                }
            } else {
                // An algorithm this entry point does not evaluate is
                // reported once, as unsupported, not as a header failure.
                report.profile_support = algorithm.clone();
                report.headers =
                    finding(Status::NotEvaluated, "blocked_by_issuer_algorithm_support");
            }
            validated_07 = Some(payload);
        }
    }
    report.facts = facts(report, c, inputs, validated_07.as_ref());
}

fn payload_failure(error: &Error) -> Finding {
    match error {
        Error::Json(_) => finding(Status::Failed, "payload_json_or_data_model"),
        Error::Jcs(_) => finding(Status::Failed, "payload_jcs"),
        Error::NonCanonicalPayload => finding(Status::Failed, "payload_not_jcs_canonical"),
        Error::Validation(message) => finding_with(Status::Failed, "payload_validation", message),
        _ => finding(Status::Failed, "payload_rejected"),
    }
}

fn header_failure(error: &Error) -> Finding {
    match error {
        Error::Header(message) => finding_with(Status::Failed, "protected_header_rule", message),
        Error::Cose(message) => finding_with(Status::Failed, "cose_envelope_rule", message),
        _ => finding(Status::Failed, "header_rejected"),
    }
}

/// Any failure fails the set. Otherwise anything unsupported makes the set
/// unsupported, anything else not passed leaves it unestablished.
fn combine(prerequisites: &[&Finding]) -> Finding {
    let any = |status| prerequisites.iter().any(|f| f.status == status);
    if any(Status::Failed) {
        finding(Status::Failed, "named_prerequisite_failed")
    } else if any(Status::Unsupported) {
        finding(Status::Unsupported, "named_prerequisite_unsupported")
    } else if prerequisites.iter().all(|f| ok(f)) {
        finding(
            Status::Passed,
            "named_prerequisites_only_caller_asserted_not_conformance_or_acceptance",
        )
    } else {
        finding(Status::Unestablished, "named_prerequisite_unestablished")
    }
}

fn empty_context() -> IssuerFactContext {
    IssuerFactContext {
        statement_sha256: None,
        issuer: None,
        issuer_key: None,
        attachment_index: None,
        service_identity: None,
        service_identifier_standing: None,
    }
}

fn fact_blocked(
    kind: IssuerFactKind,
    context: IssuerFactContext,
    code: &'static str,
) -> IssuerFactFinding {
    IssuerFactFinding {
        kind,
        applicability: IssuerFactApplicability::NotEvaluated,
        outcome: IssuerFactOutcome::NotEvaluated,
        reason: None,
        origin: None,
        context,
        code,
        applied_metadata_index: None,
    }
}

/// The internal default: nothing was attempted, so the fact is undetermined.
fn fact_undetermined(
    kind: IssuerFactKind,
    context: IssuerFactContext,
    code: &'static str,
) -> IssuerFactFinding {
    IssuerFactFinding {
        kind,
        applicability: IssuerFactApplicability::Applicable,
        outcome: IssuerFactOutcome::Undetermined,
        reason: Some(IssuerFactFailureReason::NotAttempted),
        origin: Some(IssuerFactReasonOrigin::InternalNotAttempted),
        context,
        code,
        applied_metadata_index: None,
    }
}

fn facts(
    report: &PserVerificationReport<'_>,
    c: &TransparentStatementReport<'_>,
    inputs: &StatementVerificationInputs<'_>,
    validated_07: Option<&Payload>,
) -> IssuerFactReport {
    let issuer = c.outer.claims.as_ref().map(|claims| claims.issuer.clone());
    let issuer_key = match inputs.issuer.map(|key| key.public_key) {
        Some(TsPublicKey::Ed25519(bytes)) => Some(bytes),
        _ => None,
    };
    let statement_context = IssuerFactContext {
        statement_sha256: report.statement_sha256,
        issuer,
        issuer_key,
        ..empty_context()
    };
    // Both kinds are disclosures about the Issuer of a 0.7 statement. Without
    // exact Issuer text and a validated 0.7 payload there is no context.
    let parseable = statement_context.issuer.is_some() && validated_07.is_some();

    let kind = IssuerFactKind::DelegationCredential;
    let delegation = match validated_07.map(Payload::attestation_binding_mode) {
        Some(BindingMode::DelegatedWitness) if parseable => fact_undetermined(
            kind,
            statement_context.clone(),
            "delegated_authorization_undetermined",
        ),
        Some(BindingMode::DirectWitness) if parseable => IssuerFactFinding {
            applicability: IssuerFactApplicability::NotApplicable,
            outcome: IssuerFactOutcome::NotApplicable,
            ..fact_blocked(
                kind,
                statement_context.clone(),
                "direct_witness_delegation_not_applicable_not_ownership_or_hardware_assurance",
            )
        },
        _ => fact_blocked(
            kind,
            statement_context.clone(),
            "fact_context_not_parseable_blocked",
        ),
    };

    let kind = IssuerFactKind::ServiceAffiliationDisclosure;
    let service_affiliations = c
        .receipts
        .iter()
        .map(|receipt| {
            // Decoded, Receipt-controlled text. Its standing comes only from
            // that Receipt's own association and trust checks.
            let service_identity = receipt.claims.as_ref().map(|claims| claims.issuer.clone());
            let standing = service_identity.as_ref().map(|_| {
                if ok(&receipt.acceptable_for_registration) {
                    ServiceIdentifierStanding::AssociatedUnderCallerAssertedTrust
                } else {
                    ServiceIdentifierStanding::Unauthenticated
                }
            });
            let context = IssuerFactContext {
                attachment_index: Some(receipt.index),
                service_identity,
                service_identifier_standing: standing,
                ..statement_context.clone()
            };
            if !parseable {
                fact_blocked(kind, context, "fact_context_not_parseable_blocked")
            } else if context.service_identity.is_none() {
                fact_blocked(kind, context, "service_identity_not_parseable_blocked")
            } else {
                // Never the unaffiliated case, and never inferred from the
                // payload issuerAffiliation member.
                fact_undetermined(
                    kind,
                    context,
                    "service_affiliation_undetermined_not_unaffiliated",
                )
            }
        })
        .collect::<Vec<_>>();
    let service_affiliation_scope = match c.outer.container {
        ReceiptContainerState::Present => ServiceAffiliationScope::PerAttachedReceipt,
        ReceiptContainerState::Absent => ServiceAffiliationScope::NoAttachedReceipts,
        _ => ServiceAffiliationScope::NotEvaluated,
    };
    IssuerFactReport {
        delegation,
        service_affiliation_scope,
        service_affiliations,
        metadata_input: FactMetadataInputStatus::NoneSupplied,
        metadata_items_supplied: report.facts.metadata_items_supplied,
        metadata: Vec::new(),
    }
}

/// Which fact one well-formed, matching item is bound to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Delegation,
    Affiliation(usize),
}

fn target_mut(facts: &mut IssuerFactReport, target: Target) -> &mut IssuerFactFinding {
    match target {
        Target::Delegation => &mut facts.delegation,
        Target::Affiliation(index) => &mut facts.service_affiliations[index],
    }
}

/// Decides one item against this call's context. `Ok` names the single
/// applicable fact it is bound to; `Err` is its explicit input finding.
fn bind(
    facts: &IssuerFactReport,
    item: &CallerReportedFactFailure<'_>,
) -> Result<Target, (FactMetadataDisposition, &'static str)> {
    use FactMetadataDisposition as D;
    // Shape for the fact kind, then input limits.
    let wanted = match (item.kind, item.attachment_index, item.service_identity) {
        (IssuerFactKind::DelegationCredential, None, None) => None,
        (IssuerFactKind::DelegationCredential, _, _) => {
            return Err((
                D::Malformed,
                "delegation_item_must_not_carry_attachment_context",
            ));
        }
        (IssuerFactKind::ServiceAffiliationDisclosure, Some(index), Some(service)) => {
            Some((index, service))
        }
        (IssuerFactKind::ServiceAffiliationDisclosure, _, _) => {
            return Err((D::Malformed, "affiliation_item_requires_attachment_context"));
        }
    };
    if item.issuer.len() > MAX_TEXT_BYTES
        || wanted.is_some_and(|(_, service)| service.len() > MAX_TEXT_BYTES)
    {
        return Err((D::Malformed, "fact_metadata_text_limit"));
    }
    // Exact presented bytes of this call.
    if facts
        .delegation
        .context
        .statement_sha256
        .is_some_and(|digest| digest != item.statement_sha256)
    {
        return Err((D::Mismatched, "statement_sha256_mismatch"));
    }
    let (target, fact) = match wanted {
        None => (Target::Delegation, &facts.delegation),
        Some((index, _)) => match facts.service_affiliations.get(index) {
            Some(fact) => (Target::Affiliation(index), fact),
            None if facts.service_affiliation_scope == ServiceAffiliationScope::NotEvaluated => {
                return Err((D::ContextNotEvaluated, "fact_context_not_evaluated"));
            }
            None => return Err((D::Mismatched, "attachment_index_out_of_range")),
        },
    };
    if fact.applicability == IssuerFactApplicability::NotEvaluated {
        return Err((D::ContextNotEvaluated, "fact_context_not_evaluated"));
    }
    let context = &fact.context;
    if context.issuer.as_deref() != Some(item.issuer) {
        return Err((D::Mismatched, "issuer_text_mismatch"));
    }
    match context.issuer_key {
        None => return Err((D::Mismatched, "issuer_key_not_supplied_to_this_call")),
        Some(key) if key != item.issuer_key => {
            return Err((D::Mismatched, "issuer_key_mismatch"));
        }
        Some(_) => {}
    }
    if wanted.is_some_and(|(_, service)| context.service_identity.as_deref() != Some(service)) {
        return Err((D::Mismatched, "service_identity_mismatch"));
    }
    if fact.applicability == IssuerFactApplicability::NotApplicable {
        return Err((D::FactNotApplicable, "fact_not_applicable_in_this_call"));
    }
    Ok(target)
}

/// Applies failure-only caller metadata. An item changes only the reason and
/// origin of the one fact it is exactly bound to. It never changes an
/// outcome, and it cannot stand in for another fact.
fn apply_fact_metadata(facts: &mut IssuerFactReport, items: &[CallerReportedFactFailure<'_>]) {
    use FactMetadataDisposition as D;
    if items.is_empty() {
        return;
    }
    let limit = (1 + facts.service_affiliations.len()).min(MAX_FACT_METADATA_ITEMS);
    let examined = &items[..items.len().min(MAX_FACT_METADATA_ITEMS)];
    if items.len() > limit {
        facts.metadata_input = FactMetadataInputStatus::ExcessRejected;
        facts.metadata = examined
            .iter()
            .enumerate()
            .map(|(metadata_index, item)| FactMetadataFinding {
                metadata_index,
                kind: item.kind,
                disposition: D::Excess,
                code: "excess_fact_metadata_items",
            })
            .collect();
        return;
    }
    let bound: Vec<_> = examined.iter().map(|item| bind(facts, item)).collect();
    for (metadata_index, (item, result)) in examined.iter().zip(&bound).enumerate() {
        let (disposition, code) = match *result {
            Err(rejected) => rejected,
            Ok(target) if bound.iter().filter(|other| **other == Ok(target)).count() > 1 => {
                (D::Duplicate, "duplicate_fact_binding")
            }
            Ok(target) => {
                let fact = target_mut(facts, target);
                fact.reason = Some(item.reason);
                fact.origin = Some(IssuerFactReasonOrigin::CallerReportedFailure);
                fact.applied_metadata_index = Some(metadata_index);
                (
                    D::Applied,
                    "caller_reported_failure_applied_not_authenticated",
                )
            }
        };
        facts.metadata.push(FactMetadataFinding {
            metadata_index,
            kind: item.kind,
            disposition,
            code,
        });
    }
    facts.metadata_input = if facts
        .metadata
        .iter()
        .all(|finding| finding.disposition == D::Applied)
    {
        FactMetadataInputStatus::AllApplied
    } else {
        FactMetadataInputStatus::SomeRejected
    };
}
