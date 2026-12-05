// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Wilder Management Inc. (d/b/a Wilder Robotics) <rob@wilder-robotics.com>
// pask-site is licensed AGPL-3.0-only with a commercial exception; see
// COMMERCIAL-EXCEPTION.md in the workspace root.

//! GAP07-05 issuance-id contract.
//!
//! `Ed25519SiteProducer::new` draws a fresh `uuid:`-form id from the
//! operating system. Tests that need the pre-change digest inject
//! `HistoricalDeterministicIssuanceIds` and are marked as historical
//! controls. Those controls are not evidence that the production path is
//! deterministic.

mod common;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::thread;

use pask_adapter::{
    AdapterOutcome, AdapterWriteIn, InMemoryDedupLog, buildium::build_note, mock::MockHttpTransport,
};
use pask_site::{
    Ed25519SiteProducer, FixedClock, HistoricalDeterministicIssuanceIds, IssuanceIdSource,
    ReferenceSite, SiteError, SiteProducer, fixtures::res_001,
};
use pask_wire::Payload;

/// Signed RES-001 receipt id at base `45eac899d8319ad7f6be562cc8e2c37f12dfad35`,
/// when the id was `uuid:` plus the UUIDv4-shaped SHA-256 prefix of
/// `eng:res-001:20261015-140000`.
const HISTORICAL_RES_001_ID: &str = "uuid:c1ef2f30-0839-4d95-a699-fd7f6a6b8be2";

/// SHA-256 of the signed RES-001 receipt produced by the base constructor
/// above, fixed clock `2026-10-15T14:00:00Z`, length 2058 bytes, when the
/// evidence files still have their committed LF bytes.
const BASE_RES_001_RECEIPT_SHA256: &str =
    "sha256:1d0cd4b04812fe54d6c6dfcc50ada6f54d8fe2177a1c961709004cb9c7dada2e";

/// Committed SHA-256 of the two RES-001 observation files, LF line endings.
const OBSERVATION_01_SHA256: &str =
    "sha256:5932312872c906678d568b527ded14cf9a2c94de634dfb2020e115dd882b28e4";
const OBSERVATION_02_SHA256: &str =
    "sha256:57455e5d5467200343e5556f28dab4c7e16dba5b9637e830236e6f785ad9e623";

const FROZEN_CLOCK: &str = "2026-10-15T14:00:00Z";

struct FailingIssuanceIds;

impl IssuanceIdSource for FailingIssuanceIds {
    fn next_issuance_uuid(&self, _engagement_id: &str) -> Result<String, SiteError> {
        Err(SiteError::IssuanceIdUnavailable)
    }
}

struct ScriptedIssuanceIds {
    next: Mutex<Vec<Result<String, SiteError>>>,
}

impl IssuanceIdSource for ScriptedIssuanceIds {
    fn next_issuance_uuid(&self, _engagement_id: &str) -> Result<String, SiteError> {
        self.next
            .lock()
            .expect("scripted issuance id lock")
            .remove(0)
    }
}

fn os_producer() -> (Ed25519SiteProducer, ed25519_dalek::VerifyingKey) {
    let (signing, verifying) = common::res_001_keypair();
    let producer = Ed25519SiteProducer::new(
        res_001::site_config(),
        Arc::new(FixedClock::new(FROZEN_CLOCK)),
        signing,
    );
    (producer, verifying)
}

fn receipt_id(payload: &Payload) -> String {
    serde_json::to_value(payload)
        .expect("payload serializes")
        .get("id")
        .and_then(serde_json::Value::as_str)
        .expect("payload id")
        .to_owned()
}

fn without_issuance_identity(payload: &Payload) -> serde_json::Value {
    let mut value = serde_json::to_value(payload).expect("payload serializes");
    let object = value.as_object_mut().expect("payload object");
    object.remove("id");
    object
        .get_mut("chain")
        .and_then(serde_json::Value::as_object_mut)
        .expect("chain object")
        .remove("hash");
    value
}

fn assert_fresh_uuid_form(id: &str) {
    let body = id
        .strip_prefix("uuid:")
        .unwrap_or_else(|| panic!("receipt id {id} is missing the uuid: prefix"));
    let parts: Vec<&str> = body.split('-').collect();
    assert_eq!(parts.len(), 5, "{id}");
    let widths = [8, 4, 4, 4, 12];
    for (part, width) in parts.iter().zip(widths) {
        assert_eq!(part.len(), width, "{id}");
        assert!(
            part.chars()
                .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase()),
            "{id}"
        );
    }
    assert_eq!(&parts[2][..1], "4", "version nibble: {id}");
    let variant = u8::from_str_radix(&parts[3][..1], 16).expect("variant nibble");
    assert!((0x8..=0xb).contains(&variant), "variant nibble: {id}");
}

fn verify_id(bytes: &[u8], verifying: &ed25519_dalek::VerifyingKey) -> (Payload, String) {
    let payload = pask_wire::verify_ed25519(bytes, verifying).expect("signature verifies");
    let id = receipt_id(&payload);
    assert_fresh_uuid_form(&id);
    assert_eq!(payload.spec(), "wilder.pser/0.5");
    assert!(payload.adapter_is_write_only());
    (payload, id)
}

#[test]
fn production_constructor_issues_distinct_ids_for_identical_inputs() {
    let (producer, verifying) = os_producer();
    let request = common::request();
    let first_bytes = producer.produce(&request).expect("first issuance");
    let second_bytes = producer.produce(&request).expect("second issuance");
    assert_ne!(first_bytes, second_bytes);

    let (first, first_id) = verify_id(&first_bytes, &verifying);
    let (second, second_id) = verify_id(&second_bytes, &verifying);
    assert_ne!(first_id, second_id);
    assert_ne!(first_id, HISTORICAL_RES_001_ID);
    assert_ne!(second_id, HISTORICAL_RES_001_ID);
    assert_eq!(first.engagement_id(), second.engagement_id());
    assert_eq!(first.chain_seq(), second.chain_seq());
    assert_ne!(first.chain_hash(), second.chain_hash());
    assert_eq!(
        without_issuance_identity(&first),
        without_issuance_identity(&second)
    );
}

#[test]
fn fresh_producer_instances_issue_distinct_ids() {
    let (first_producer, verifying) = os_producer();
    let (second_producer, _) = os_producer();
    let request = common::request();
    let first_bytes = first_producer.produce(&request).expect("first instance");
    let second_bytes = second_producer.produce(&request).expect("second instance");
    let (_, first_id) = verify_id(&first_bytes, &verifying);
    let (_, second_id) = verify_id(&second_bytes, &verifying);
    assert_ne!(first_id, second_id);
    assert_ne!(first_id, HISTORICAL_RES_001_ID);
    assert_ne!(second_id, HISTORICAL_RES_001_ID);
}

#[test]
fn parallel_issuance_draws_distinct_ids() {
    let (producer, verifying) = os_producer();
    let producer = Arc::new(producer);
    let mut handles = Vec::new();
    for _ in 0..8 {
        let producer = Arc::clone(&producer);
        let request = common::request();
        handles.push(thread::spawn(move || {
            producer.produce(&request).expect("parallel issuance")
        }));
    }

    let mut ids = HashSet::new();
    for handle in handles {
        let bytes = handle.join().expect("issuance thread");
        let (_, id) = verify_id(&bytes, &verifying);
        assert_ne!(id, HISTORICAL_RES_001_ID);
        assert!(ids.insert(id), "parallel issuances reused an id");
    }
    assert_eq!(ids.len(), 8);
}

#[test]
fn issuance_source_failure_signs_nothing() {
    let (signing, verifying) = common::res_001_keypair();
    let request = common::request();
    let failing = Ed25519SiteProducer::with_issuance_id_source(
        res_001::site_config(),
        Arc::new(FixedClock::new(FROZEN_CLOCK)),
        signing,
        Arc::new(FailingIssuanceIds),
    );
    let error = failing.produce(&request).expect_err("rng failure");
    assert!(matches!(error, SiteError::IssuanceIdUnavailable));

    // The same request is otherwise valid: a historical source still signs it.
    // The failure above therefore stopped before signing, and it did not
    // substitute the historical id.
    let (signing, _) = common::res_001_keypair();
    let historical = Ed25519SiteProducer::with_issuance_id_source(
        res_001::site_config(),
        Arc::new(FixedClock::new(FROZEN_CLOCK)),
        signing,
        Arc::new(HistoricalDeterministicIssuanceIds),
    );
    let bytes = historical.produce(&request).expect("historical control");
    let payload = pask_wire::verify_ed25519(&bytes, &verifying).expect("historical verifies");
    assert_eq!(receipt_id(&payload), HISTORICAL_RES_001_ID);
}

#[test]
fn injected_ids_are_signed_and_a_later_failure_does_not_fall_back() {
    let (signing, verifying) = common::res_001_keypair();
    let request = common::request();
    let producer = Ed25519SiteProducer::with_issuance_id_source(
        res_001::site_config(),
        Arc::new(FixedClock::new(FROZEN_CLOCK)),
        signing,
        Arc::new(ScriptedIssuanceIds {
            next: Mutex::new(vec![
                Ok("00000000-0000-4000-8000-0000000000aa".to_owned()),
                Err(SiteError::IssuanceIdUnavailable),
            ]),
        }),
    );

    let first = producer.produce(&request).expect("scripted issuance");
    let payload = pask_wire::verify_ed25519(&first, &verifying).expect("scripted verifies");
    assert_eq!(
        receipt_id(&payload),
        "uuid:00000000-0000-4000-8000-0000000000aa"
    );
    assert_ne!(receipt_id(&payload), HISTORICAL_RES_001_ID);

    let second = producer.produce(&request).expect_err("second draw fails");
    assert!(matches!(second, SiteError::IssuanceIdUnavailable));
}

/// Historical control. The issuance id matches the base receipt.
/// It is not evidence that `Ed25519SiteProducer::new` is deterministic.
///
/// The full signed blob also depends on the evidence file bytes. Those
/// `.txt` fixtures are not marked `eol=lf`, so a Windows checkout can
/// rewrite them and change the evidence digest. When the files still match
/// the committed bytes, the receipt must match the base capture.
#[test]
fn historical_deterministic_source_reproduces_base_receipt() {
    let (producer, verifying) = common::producer();
    let request = common::request();
    let first = producer.produce(&request).expect("historical produce");
    let second = producer.produce(&request).expect("historical repeat");
    assert_eq!(first, second);
    let payload = pask_wire::verify_ed25519(&first, &verifying).expect("historical verifies");
    assert_eq!(receipt_id(&payload), HISTORICAL_RES_001_ID);
    assert_eq!(payload.spec(), "wilder.pser/0.5");

    let observation_01 = include_bytes!("../fixtures/res-001/evidence/files/observation-01.txt");
    let observation_02 = include_bytes!("../fixtures/res-001/evidence/files/observation-02.txt");
    if pask_wire::sha256_prefixed(observation_01) == OBSERVATION_01_SHA256
        && pask_wire::sha256_prefixed(observation_02) == OBSERVATION_02_SHA256
    {
        assert_eq!(
            pask_wire::sha256_prefixed(&first),
            BASE_RES_001_RECEIPT_SHA256
        );
    }
}

#[test]
fn distinct_ids_still_verify_and_chain_link() {
    let (producer, verifying) = os_producer();
    let mut head_request = common::request();
    head_request.chain_seq = 0;
    head_request.chain_prev_hash = None;
    let head_bytes = producer.produce(&head_request).expect("chain head");
    let (head, head_id) = verify_id(&head_bytes, &verifying);

    let mut next_request = common::request();
    next_request.chain_seq = 1;
    next_request.chain_prev_hash = Some(head.chain_hash().to_owned());
    let next_bytes = producer.produce(&next_request).expect("chain successor");
    let (next, next_id) = verify_id(&next_bytes, &verifying);

    assert_ne!(head_id, next_id);
    assert_eq!(next.chain_prev_hash(), Some(head.chain_hash()));
    let report = pask_wire::verify_chain(&[head, next]).expect("chain links");
    assert!(report.affiliation_is_uniform());
}

#[test]
fn exact_retransmission_preserves_original_bytes() {
    let (producer, verifying) = os_producer();
    let request = common::request();
    let signed = producer.produce(&request).expect("one issuance");
    let original = signed.clone();
    let payload = pask_wire::verify_ed25519(&signed, &verifying).expect("issued receipt");
    let (_, expected_note) = build_note(&payload, &signed).expect("note");
    let expected_body = serde_json::to_value(&expected_note).expect("note json");

    let transport = Arc::new(MockHttpTransport::new(vec![
        common::success_response(),
        common::success_response(),
    ]));
    let adapter = common::buildium(transport.clone(), Arc::new(InMemoryDedupLog::new()));
    let first = adapter.push(&signed, &verifying).expect("first delivery");
    let second = adapter.push(&signed, &verifying).expect("retransmission");

    assert_eq!(signed, original);
    assert!(matches!(
        first,
        AdapterOutcome::Pushed {
            adapter_name: "buildium",
            adapter_receipt_id,
            ..
        } if adapter_receipt_id == "buildium-note-42"
    ));
    assert!(matches!(
        second,
        AdapterOutcome::AlreadyPushed {
            adapter_name: "buildium",
            prior_receipt_id,
        } if prior_receipt_id == "buildium-note-42"
    ));
    assert_eq!(transport.recorded_calls().len(), 1);
    assert_eq!(
        transport.recorded_calls()[0].body.as_ref(),
        Some(&expected_body)
    );

    let again = producer.produce(&request).expect("new issuance");
    assert_ne!(again, original);
    let (_, again_id) = verify_id(&again, &verifying);
    let (_, original_id) = verify_id(&original, &verifying);
    assert_ne!(again_id, original_id);
}

#[test]
fn calling_the_producer_again_creates_a_new_issuance() {
    let (producer, _) = os_producer();
    let request = common::request();
    let transport = Arc::new(MockHttpTransport::new(vec![
        common::success_response(),
        common::success_response(),
    ]));
    let adapter = common::buildium(transport.clone(), Arc::new(InMemoryDedupLog::new()));
    let site = ReferenceSite::new(Arc::new(producer), adapter);

    let first = site.run_engagement(&request).expect("first run");
    let second = site.run_engagement(&request).expect("second run");
    assert!(matches!(
        first,
        AdapterOutcome::Pushed {
            adapter_name: "buildium",
            ..
        }
    ));
    assert!(matches!(
        second,
        AdapterOutcome::Pushed {
            adapter_name: "buildium",
            ..
        }
    ));
    let calls = transport.recorded_calls();
    assert_eq!(calls.len(), 2);
    assert_ne!(calls[0].body, calls[1].body);
}
