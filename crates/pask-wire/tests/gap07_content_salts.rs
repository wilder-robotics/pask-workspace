// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Wilder Management Inc. (d/b/a Wilder Robotics)
//! GAP07-07: public-API tests for retained-content preparation with fresh salts.
//!
//! All inputs are public synthetic records. The salts in these tests come from
//! the operating-system source through the public function, except where a test
//! is labeled as using the SYNTHETIC FIXED SALTS of the existing vector table
//! with the unchanged low-level API. Observed differences between draws are
//! wiring checks. They are not a measurement of entropy.
#![cfg(feature = "std")]

use pask_wire::content_production::{ContentProductionError, prepare_content_with_fresh_salts};
use pask_wire::proposed_content::{
    CONSTRUCTION, ContentError, ContentHeader, DisclosedFact, MAX_FACT_BYTES, MAX_FACTS,
    MAX_JSON_DEPTH, MAX_PROOF_HASHES, MAX_TOTAL_FACT_BYTES, PreparedContent, SCOPE, SaltedFact,
    prepare_content, verify_content_disclosures,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

const VOCAB: &str = "sha256:030cd709841fc057ba76f2568d44401b36d8ce823369756e11e2989309d4468d";
/// Root of the empty block for `VOCAB`, as recorded in the existing vector
/// table (`tree-0`) and recalculated outside this crate with Python `hashlib`.
const EMPTY_ROOT_DIGEST: &str =
    "sha256:e842b402c8871fee89a303465c2c2c6a00a5630834f8fe1b2243c10c474df107";

fn header() -> ContentHeader<'static> {
    ContentHeader {
        construction: CONSTRUCTION,
        scope: SCOPE,
        vocabulary_digest: VOCAB,
    }
}

fn sample(index: usize) -> String {
    format!(
        r#"{{"assertedBy":"site-policy","basis":"declared","name":"sample.fact-{index:03}","value":{index}}}"#
    )
}

fn slices(bodies: &[String]) -> Vec<&[u8]> {
    bodies.iter().map(String::as_bytes).collect()
}

/// A canonical record of exactly `len` octets named `sample.fact-<index>`.
fn sized(index: usize, len: usize) -> String {
    let empty = format!(
        r#"{{"assertedBy":"site-policy","basis":"declared","name":"sample.fact-{index:03}","value":""}}"#
    );
    empty.replace(
        r#""value":"""#,
        &format!(r#""value":"{}""#, "x".repeat(len - empty.len())),
    )
}

fn rejected(records: &[&[u8]]) -> ContentProductionError {
    // Matched by hand so a failure here never formats a prepared block.
    match prepare_content_with_fresh_salts(&header(), records) {
        Err(error) => error,
        Ok(_) => panic!("the input must be rejected"),
    }
}

fn content(error: ContentError) -> ContentProductionError {
    ContentProductionError::Content(error)
}

// ---- Independent recomputation of Figure 2 (Section 5.3), written from the
// ---- draft text with SHA-256 only. It calls nothing in `proposed_content`.

const D: &[u8] = b"PASK-LOCAL-CONTENT-TREE/1\0";

fn h(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(D);
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn ref_header(count: u64) -> [u8; 32] {
    let c = b"pask-local-content-tree/1";
    let s = b"PRESENTED_AT_SEAL";
    let v: [u8; 32] = hex::decode(&VOCAB[7..]).unwrap().try_into().unwrap();
    h(&[
        &[0x00],
        &count.to_be_bytes(),
        &(c.len() as u64).to_be_bytes(),
        c,
        &(s.len() as u64).to_be_bytes(),
        s,
        &v,
    ])
}

fn ref_leaf(header: &[u8; 32], index: u64, salt: &[u8; 32], fact: &[u8]) -> [u8; 32] {
    h(&[
        &[0x01],
        header,
        &index.to_be_bytes(),
        salt,
        &(fact.len() as u64).to_be_bytes(),
        fact,
    ])
}

fn ref_split(count: usize) -> usize {
    let mut k = 1;
    while k * 2 < count {
        k *= 2;
    }
    k
}

fn ref_tree(header: &[u8; 32], leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => h(&[&[0x02], header]),
        1 => leaves[0],
        n => {
            let k = ref_split(n);
            h(&[
                &[0x03],
                &ref_tree(header, &leaves[..k]),
                &ref_tree(header, &leaves[k..]),
            ])
        }
    }
}

fn ref_path(header: &[u8; 32], leaves: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    if leaves.len() <= 1 {
        return Vec::new();
    }
    let k = ref_split(leaves.len());
    let (mut path, sibling) = if index < k {
        (
            ref_path(header, &leaves[..k], index),
            ref_tree(header, &leaves[k..]),
        )
    } else {
        (
            ref_path(header, &leaves[k..], index - k),
            ref_tree(header, &leaves[..k]),
        )
    };
    path.push(sibling);
    path
}

fn ref_root_digest(header: &[u8; 32], leaves: &[[u8; 32]]) -> String {
    format!(
        "sha256:{}",
        hex::encode(h(&[&[0x04], header, &ref_tree(header, leaves)]))
    )
}

/// Disclose every name (given in ascending ASCII order) and check the block
/// against the independent recomputation: indices, leaves, sibling paths and
/// root. Returns the disclosures in committed order.
fn check_against_reference<'a>(
    block: &PreparedContent<'a>,
    sorted_names: &[&str],
) -> Vec<DisclosedFact<'a>> {
    assert_eq!(block.fact_count() as usize, sorted_names.len());
    let header_hash = ref_header(sorted_names.len() as u64);
    let disclosures: Vec<DisclosedFact<'a>> = sorted_names
        .iter()
        .map(|name| block.disclose(name).unwrap())
        .collect();
    let leaves: Vec<[u8; 32]> = disclosures
        .iter()
        .enumerate()
        .map(|(index, d)| {
            assert_eq!(d.index as usize, index);
            ref_leaf(&header_hash, index as u64, &d.salt, d.record)
        })
        .collect();
    for (index, d) in disclosures.iter().enumerate() {
        assert!(d.siblings.len() <= MAX_PROOF_HASHES);
        assert_eq!(d.siblings, ref_path(&header_hash, &leaves, index));
    }
    assert_eq!(block.root_digest(), ref_root_digest(&header_hash, &leaves));
    assert_eq!(
        block.root_digest(),
        format!("sha256:{}", hex::encode(block.root()))
    );
    disclosures
}

fn assert_salts_distinct(disclosures: &[DisclosedFact<'_>]) {
    for (i, d) in disclosures.iter().enumerate() {
        // The salt field is a `[u8; 32]`; state the width as an assertion too.
        assert_eq!(d.salt.len(), 32);
        assert_ne!(d.salt, [0u8; 32]);
        assert!(
            disclosures[..i]
                .iter()
                .all(|earlier| earlier.salt != d.salt)
        );
    }
}

const UNIT_MODEL: &[u8] =
    br#"{"assertedBy":"site-policy","basis":"declared","name":"unit.model","value":"synthetic-unit"}"#;
const RATED_FORCE: &[u8] = br#"{"assertedBy":"operator-entered","basis":"declared","extra":{"kept":[1,null,true]},"name":"limits.rated-force","unit":"N","value":50}"#;
const EVENT_INSTANT: &[u8] = br#"{"assertedBy":"appliance-measured","basis":"measured","name":"scene.event-instant","value":"2026-12-12T00:00:00Z"}"#;
/// Input order is deliberately not name order.
const INPUT: [&[u8]; 3] = [UNIT_MODEL, RATED_FORCE, EVENT_INSTANT];
const INPUT_SORTED_NAMES: [&str; 3] = ["limits.rated-force", "scene.event-instant", "unit.model"];

#[test]
fn fresh_block_matches_independent_leaf_root_and_disclosure_calculation() {
    let block = prepare_content_with_fresh_salts(&header(), &INPUT).unwrap();
    let disclosures = check_against_reference(&block, &INPUT_SORTED_NAMES);
    assert_salts_distinct(&disclosures);
    let report =
        verify_content_disclosures(&block.root_digest(), &header(), 3, &disclosures).unwrap();
    assert_eq!(report.membership, "MATCHED");
    assert_eq!(report.disclosure, "ALL_COMMITTED_SLOTS");
    // The helper adds no assurance the existing report does not already state.
    assert_eq!(report.root_origin, "CALLER_SUPPLIED_UNAUTHENTICATED");
    assert_eq!(report.fact_constraints, "NOT_EVALUATED");
    assert_eq!(report.evidence_comparison, "NOT_RUN");

    // A selected disclosure verifies on its own against the same root.
    let one = block.disclose("scene.event-instant").unwrap();
    let report = verify_content_disclosures(&block.root_digest(), &header(), 3, &[one]).unwrap();
    assert_eq!(report.disclosure, "SELECTED_SLOTS_ONLY");
}

#[test]
fn records_are_committed_in_ascii_name_order_with_their_own_bytes() {
    // Descending input order, so every record moves.
    let bodies: Vec<String> = (0..9).rev().map(sample).collect();
    let records = slices(&bodies);
    let block = prepare_content_with_fresh_salts(&header(), &records).unwrap();
    let names: Vec<String> = (0..9).map(|i| format!("sample.fact-{i:03}")).collect();
    let sorted: Vec<&str> = names.iter().map(String::as_str).collect();
    let disclosures = check_against_reference(&block, &sorted);
    assert_salts_distinct(&disclosures);
    for (index, d) in disclosures.iter().enumerate() {
        // Committed index i holds sample.fact-i, which was input position 8 - i.
        let input = records[8 - index];
        assert_eq!(d.record.as_ptr(), input.as_ptr());
        assert_eq!(d.record.len(), input.len());
    }
    // ASCII byte order, not numeric or locale order: '-' < '.' < digits < letters.
    let mixed: [&[u8]; 4] = [
        br#"{"assertedBy":"site-policy","basis":"declared","name":"a.b","value":0}"#,
        br#"{"assertedBy":"site-policy","basis":"declared","name":"a-b","value":0}"#,
        br#"{"assertedBy":"site-policy","basis":"declared","name":"a0","value":0}"#,
        br#"{"assertedBy":"site-policy","basis":"declared","name":"a","value":0}"#,
    ];
    let block = prepare_content_with_fresh_salts(&header(), &mixed).unwrap();
    check_against_reference(&block, &["a", "a-b", "a.b", "a0"]);
}

#[test]
fn repeated_production_calls_draw_new_salts_from_the_os_source() {
    // Wiring check only. Identical input, four calls: no root and no salt may
    // repeat, which a constant, a counter restarted per call, or a value
    // derived from the records or header would violate.
    let mut roots: Vec<[u8; 32]> = Vec::new();
    let mut salts: Vec<[u8; 32]> = Vec::new();
    for _ in 0..4 {
        let block = prepare_content_with_fresh_salts(&header(), &INPUT).unwrap();
        let disclosures = check_against_reference(&block, &INPUT_SORTED_NAMES);
        assert!(!roots.contains(&block.root()));
        roots.push(block.root());
        for d in disclosures {
            assert_ne!(d.salt, [0u8; 32]);
            assert!(!salts.contains(&d.salt));
            salts.push(d.salt);
        }
    }
    assert_eq!(salts.len(), 12);
}

#[test]
fn parallel_production_calls_do_not_share_salts() {
    let handles: Vec<_> = (0..4)
        .map(|_| {
            std::thread::spawn(|| {
                let mut salts = Vec::new();
                for _ in 0..8 {
                    let block = prepare_content_with_fresh_salts(&header(), &INPUT).unwrap();
                    for name in INPUT_SORTED_NAMES {
                        salts.push(block.disclose(name).unwrap().salt);
                    }
                }
                salts
            })
        })
        .collect();
    let mut all: Vec<[u8; 32]> = Vec::new();
    for handle in handles {
        all.extend(handle.join().unwrap());
    }
    assert_eq!(all.len(), 96);
    let mut unique = all.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), all.len());
}

#[test]
fn zero_facts_return_the_unchanged_empty_root_every_time() {
    let first = prepare_content_with_fresh_salts(&header(), &[]).unwrap();
    let second = prepare_content_with_fresh_salts(&header(), &[]).unwrap();
    for block in [&first, &second] {
        assert_eq!(block.fact_count(), 0);
        assert_eq!(block.root_digest(), EMPTY_ROOT_DIGEST);
        assert_eq!(block.root_digest(), ref_root_digest(&ref_header(0), &[]));
        assert_eq!(
            block.root(),
            prepare_content(&header(), &[]).unwrap().root()
        );
        assert_eq!(
            block.disclose("unit.model").err(),
            Some(ContentError::UnknownFactName)
        );
    }
    let report = verify_content_disclosures(EMPTY_ROOT_DIGEST, &header(), 0, &[]).unwrap();
    assert_eq!(report.membership, "MATCHED");
    // A different vocabulary digest is still bound into the empty root.
    let other = ContentHeader {
        vocabulary_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        ..header()
    };
    let block = prepare_content_with_fresh_salts(&other, &[]).unwrap();
    assert_ne!(block.root_digest(), EMPTY_ROOT_DIGEST);
}

#[test]
fn duplicate_fact_names_reject() {
    let a = br#"{"assertedBy":"site-policy","basis":"declared","name":"unit.model","value":1}"#;
    let b = br#"{"assertedBy":"site-policy","basis":"declared","name":"unit.model","value":2}"#;
    assert_eq!(rejected(&[a, b]), content(ContentError::DuplicateFactName));
    // The same slice supplied twice is the same case.
    assert_eq!(rejected(&[a, a]), content(ContentError::DuplicateFactName));
    // Not adjacent in input order.
    assert_eq!(
        rejected(&[a, EVENT_INSTANT, b]),
        content(ContentError::DuplicateFactName)
    );
}

#[test]
fn noncanonical_json_rejects_and_is_not_canonicalized_to_pass() {
    let cases: [&[u8]; 6] = [
        // Leading whitespace.
        br#"{ "assertedBy":"site-policy","basis":"declared","name":"unit.model","value":0}"#,
        // Member order.
        br#"{"name":"unit.model","assertedBy":"site-policy","basis":"declared","value":0}"#,
        // Duplicate member.
        br#"{"assertedBy":"site-policy","basis":"declared","name":"unit.model","value":0,"value":1}"#,
        // Non-shortest number forms.
        br#"{"assertedBy":"site-policy","basis":"declared","name":"unit.model","value":1.0}"#,
        br#"{"assertedBy":"site-policy","basis":"declared","name":"unit.model","value":1e2}"#,
        // Escaped form of a character JCS writes literally.
        br#"{"assertedBy":"site-policy","basis":"declared","name":"unit.model","value":"\u0041"}"#,
    ];
    for bytes in cases {
        let before = bytes.to_vec();
        assert_eq!(rejected(&[bytes]), content(ContentError::NonCanonicalFact));
        assert_eq!(bytes, before.as_slice());
    }
    // Trailing newline after an otherwise canonical record.
    let mut with_newline = UNIT_MODEL.to_vec();
    with_newline.push(b'\n');
    assert_eq!(
        rejected(&[&with_newline]),
        content(ContentError::NonCanonicalFact)
    );
}

#[test]
fn malformed_json_rejects() {
    let cases: [&[u8]; 7] = [
        b"",
        b"{",
        b"[] garbage",
        b"null null",
        b"{\"a\":NaN}",
        br#"{"assertedBy":"site-policy","basis":"declared","name":"unit.model","value":0"#,
        b"\xff\xfe",
    ];
    for bytes in cases {
        assert_eq!(rejected(&[bytes]), content(ContentError::InvalidFactJson));
    }
    // One malformed record rejects the whole block, wherever it sits.
    assert_eq!(
        rejected(&[UNIT_MODEL, b"{", EVENT_INSTANT]),
        content(ContentError::InvalidFactJson)
    );
}

#[test]
fn fact_shape_and_name_rules_are_the_existing_ones() {
    let shape: [&[u8]; 5] = [
        b"null",
        b"[]",
        br#"{"assertedBy":"site-policy","basis":"declared","name":"unit.model"}"#,
        br#"{"assertedBy":"site-policy","name":"unit.model","value":0}"#,
        br#"{"assertedBy":"site-policy","basis":"declared","name":7,"value":0}"#,
    ];
    for bytes in shape {
        assert_eq!(rejected(&[bytes]), content(ContentError::InvalidFactShape));
    }
    let name: [&[u8]; 3] = [
        br#"{"assertedBy":"site-policy","basis":"declared","name":"","value":0}"#,
        br#"{"assertedBy":"site-policy","basis":"declared","name":"UPPER","value":0}"#,
        br#"{"assertedBy":"site-policy","basis":"declared","name":"unit_model","value":0}"#,
    ];
    for bytes in name {
        assert_eq!(rejected(&[bytes]), content(ContentError::InvalidFactName));
    }
}

#[test]
fn unsupported_numeric_forms_reject_without_rounding() {
    let ok: [&[u8]; 2] = [
        br#"{"assertedBy":"site-policy","basis":"declared","name":"unit.model","value":9007199254740991}"#,
        br#"{"assertedBy":"site-policy","basis":"declared","name":"unit.model","value":-9007199254740991}"#,
    ];
    for bytes in ok {
        assert!(prepare_content_with_fresh_salts(&header(), &[bytes]).is_ok());
    }
    let bad: [&[u8]; 4] = [
        br#"{"assertedBy":"site-policy","basis":"declared","name":"unit.model","value":9007199254740992}"#,
        br#"{"assertedBy":"site-policy","basis":"declared","name":"unit.model","value":-9007199254740992}"#,
        br#"{"assertedBy":"site-policy","basis":"declared","name":"unit.model","value":18446744073709551616}"#,
        // Nested inside a member this crate does not interpret.
        br#"{"assertedBy":"site-policy","basis":"declared","extra":[{"n":9007199254740993}],"name":"unit.model","value":0}"#,
    ];
    for bytes in bad {
        assert_eq!(rejected(&[bytes]), content(ContentError::UnsupportedNumber));
    }
}

#[test]
fn per_fact_byte_limit_accepts_the_boundary_and_rejects_one_more() {
    let at_limit = sized(0, MAX_FACT_BYTES);
    assert_eq!(at_limit.len(), 16_384);
    let block = prepare_content_with_fresh_salts(&header(), &[at_limit.as_bytes()]).unwrap();
    check_against_reference(&block, &["sample.fact-000"]);
    let over = sized(0, MAX_FACT_BYTES + 1);
    assert_eq!(over.len(), 16_385);
    assert_eq!(
        rejected(&[over.as_bytes()]),
        content(ContentError::FactByteLimit)
    );
}

#[test]
fn aggregate_byte_limit_accepts_the_boundary_and_rejects_one_more() {
    let bodies: Vec<String> = (0..64).map(|i| sized(i, MAX_FACT_BYTES)).collect();
    let mut records = slices(&bodies);
    assert_eq!(
        records.iter().map(|r| r.len()).sum::<usize>(),
        MAX_TOTAL_FACT_BYTES
    );
    assert_eq!(MAX_TOTAL_FACT_BYTES, 1_048_576);
    let block = prepare_content_with_fresh_salts(&header(), &records).unwrap();
    assert_eq!(block.fact_count(), 64);
    // One further minimal record takes the aggregate past the limit.
    let extra = sample(64);
    records.push(extra.as_bytes());
    assert_eq!(rejected(&records), content(ContentError::TotalByteLimit));
}

#[test]
fn json_depth_limit_accepts_sixteen_and_rejects_seventeen() {
    assert_eq!(MAX_JSON_DEPTH, 16);
    let nested = |arrays: usize| {
        format!(
            r#"{{"assertedBy":"site-policy","basis":"declared","name":"unit.model","value":{}0{}}}"#,
            "[".repeat(arrays),
            "]".repeat(arrays)
        )
    };
    // The outer object counts as one level.
    let at_limit = nested(15);
    assert!(prepare_content_with_fresh_salts(&header(), &[at_limit.as_bytes()]).is_ok());
    let over = nested(16);
    assert_eq!(
        rejected(&[over.as_bytes()]),
        content(ContentError::JsonDepthLimit)
    );
    // Brackets inside a string are not nesting.
    let quoted =
        br#"{"assertedBy":"site-policy","basis":"declared","name":"unit.model","value":"[[[[[[[[[[[[[[[[[[[[ {{{{"}"#;
    assert!(prepare_content_with_fresh_salts(&header(), &[quoted]).is_ok());
}

#[test]
fn fact_count_limit_accepts_256_and_rejects_257() {
    assert_eq!(MAX_FACTS, 256);
    let bodies: Vec<String> = (0..257).map(sample).collect();
    let records = slices(&bodies);
    let block = prepare_content_with_fresh_salts(&header(), &records[..256]).unwrap();
    assert_eq!(block.fact_count(), 256);
    let names: Vec<String> = (0..256).map(|i| format!("sample.fact-{i:03}")).collect();
    let sorted: Vec<&str> = names.iter().map(String::as_str).collect();
    let disclosures = check_against_reference(&block, &sorted);
    assert_salts_distinct(&disclosures);
    assert!(disclosures.iter().all(|d| d.siblings.len() == 8));
    assert_eq!(MAX_PROOF_HASHES, 8);
    let report =
        verify_content_disclosures(&block.root_digest(), &header(), 256, &disclosures).unwrap();
    assert_eq!(report.disclosure, "ALL_COMMITTED_SLOTS");

    assert_eq!(rejected(&records), content(ContentError::FactCountLimit));
    // The count is checked first: 257 malformed records report the count.
    let malformed: Vec<&[u8]> = vec![b"{"; 257];
    assert_eq!(rejected(&malformed), content(ContentError::FactCountLimit));
    // It is also reported ahead of a header error on the same call. The
    // low-level function reports the scope first; both reject the input.
    let wrong_scope = ContentHeader {
        scope: "PRESENTED_LATER",
        ..header()
    };
    assert_eq!(
        prepare_content_with_fresh_salts(&wrong_scope, &records).err(),
        Some(content(ContentError::FactCountLimit))
    );
    let salted: Vec<SaltedFact<'_>> = records
        .iter()
        .enumerate()
        .map(|(n, record)| {
            // SYNTHETIC FIXED SALTS, low-level API only.
            let mut salt = [0u8; 32];
            salt[..8].copy_from_slice(&(n as u64).to_be_bytes());
            SaltedFact { record, salt }
        })
        .collect();
    assert_eq!(
        prepare_content(&wrong_scope, &salted).err(),
        Some(ContentError::InvalidScope)
    );
    assert_eq!(
        prepare_content(&header(), &salted).err(),
        Some(ContentError::FactCountLimit)
    );
}

#[test]
fn header_errors_are_the_existing_ones() {
    let cases = [
        (
            ContentHeader {
                construction: "pask-content-tree/1",
                ..header()
            },
            ContentError::UnsupportedConstruction,
        ),
        (
            ContentHeader {
                scope: "PRESENTED_LATER",
                ..header()
            },
            ContentError::InvalidScope,
        ),
        (
            ContentHeader {
                vocabulary_digest: "sha256:030CD709841FC057BA76F2568D44401B36D8CE823369756E11E2989309D4468D",
                ..header()
            },
            ContentError::InvalidDigest,
        ),
        (
            ContentHeader {
                vocabulary_digest: "sha256:030cd709",
                ..header()
            },
            ContentError::InvalidDigest,
        ),
    ];
    for (bad_header, expected) in cases {
        for records in [&INPUT[..], &[]] {
            assert_eq!(
                prepare_content_with_fresh_salts(&bad_header, records).err(),
                Some(content(expected))
            );
        }
    }
}

#[test]
fn extra_fact_members_are_retained_unchanged_and_bound() {
    // Extra outer members, a unit, an evidence object and a remoteOrigin member
    // that this helper neither interprets nor checks against a vocabulary.
    let rich: &[u8] = br#"{"assertedBy":"robot-attributed","basis":"measured","evidence":{"digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"extra":{"nested":{"value":false}},"name":"limits.rated-force","remoteOrigin":true,"unit":"N","value":50,"zz-unknown":[true,null,"\n\t"]}"#;
    let before = rich.to_vec();
    let block = prepare_content_with_fresh_salts(&header(), &[rich]).unwrap();
    let d = block.disclose("limits.rated-force").unwrap();
    assert_eq!(d.record, before.as_slice());
    assert_eq!(d.record.as_ptr(), rich.as_ptr());
    check_against_reference(&block, &["limits.rated-force"]);
    // A well-formed attribution the first vocabulary forbids is committed as
    // supplied; the helper does not classify, drop or repair it.
    assert_eq!(
        pask_wire::proposed_constraints::classify(
            "limits.rated-force",
            "robot-attributed",
            "measured"
        ),
        pask_wire::proposed_constraints::ConstraintResult::AttributionForbidden
    );

    // Every extra member is inside the commitment: changing any one of them,
    // with the same salt, no longer matches the root.
    let salt = d.salt;
    for (from, to) in [
        ("\"value\":false", "\"value\":true"),
        ("\"remoteOrigin\":true", "\"remoteOrigin\":false"),
        ("\"unit\":\"N\"", "\"unit\":\"J\""),
        ("aaaaaaaa", "aaaaaaab"),
        ("[true,null,", "[false,null,"),
    ] {
        let text = std::str::from_utf8(rich).unwrap();
        assert!(text.contains(from));
        let changed = text.replacen(from, to, 1);
        let altered = DisclosedFact {
            record: changed.as_bytes(),
            salt,
            index: 0,
            siblings: Vec::new(),
        };
        assert_eq!(
            verify_content_disclosures(&block.root_digest(), &header(), 1, &[altered]).err(),
            Some(ContentError::RootMismatch)
        );
    }
}

#[test]
fn input_slices_stay_borrowed_and_byte_exact_on_success_and_on_rejection() {
    let bodies: Vec<String> = (0..5).rev().map(sample).collect();
    let snapshot = bodies.clone();
    let records = slices(&bodies);
    let pointers: Vec<(*const u8, usize)> = records.iter().map(|r| (r.as_ptr(), r.len())).collect();

    let block = prepare_content_with_fresh_salts(&header(), &records).unwrap();
    for (position, record) in records.iter().enumerate() {
        let d = block
            .disclose(&format!("sample.fact-{:03}", 4 - position))
            .unwrap();
        // Same memory, not a copy.
        assert_eq!((d.record.as_ptr(), d.record.len()), pointers[position]);
        assert_eq!(d.record, *record);
    }
    // The caller's slice of slices keeps its own order.
    assert_eq!(
        records
            .iter()
            .map(|r| (r.as_ptr(), r.len()))
            .collect::<Vec<_>>(),
        pointers
    );
    drop(block);
    assert_eq!(bodies, snapshot);

    // A rejected call leaves the same input untouched.
    let mut with_bad = records.clone();
    with_bad.push(b"{");
    assert_eq!(rejected(&with_bad), content(ContentError::InvalidFactJson));
    assert_eq!(bodies, snapshot);
}

#[test]
fn old_api_and_existing_vector_table_are_unchanged() {
    // SYNTHETIC FIXED SALTS from the existing table, used only with the
    // unchanged low-level `prepare_content`. The table's recorded roots, leaves
    // and paths must still be reproduced exactly, and the fresh-salt helper
    // must agree with the table on everything except the salts.
    let table: Value =
        serde_json::from_str(include_str!("fixtures/proposed07/content-tree-v1.json")).unwrap();
    assert_eq!(table["construction"], CONSTRUCTION);
    assert_eq!(table["scope"], SCOPE);
    assert_eq!(table["vocabulary_digest"], VOCAB);
    let mut groups = 0;
    for group in table["groups"].as_array().unwrap() {
        let rows = group["facts"].as_array().unwrap();
        let bodies: Vec<Vec<u8>> = rows
            .iter()
            .map(|row| hex::decode(row["canonical_hex"].as_str().unwrap()).unwrap())
            .collect();
        let salted: Vec<SaltedFact<'_>> = rows
            .iter()
            .zip(&bodies)
            .map(|(row, body)| SaltedFact {
                record: body,
                salt: hex::decode(row["salt_hex"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
            })
            .collect();
        let names: Vec<&str> = rows
            .iter()
            .map(|row| row["fact"]["name"].as_str().unwrap())
            .collect();
        let recorded_root = group["root_digest"].as_str().unwrap();

        let old = prepare_content(&header(), &salted).unwrap();
        assert_eq!(old.root_digest(), recorded_root);
        let old_disclosures = check_against_reference(&old, &names);
        for (row, d) in rows.iter().zip(&old_disclosures) {
            assert_eq!(u64::from(d.index), row["index"].as_u64().unwrap());
            assert_eq!(hex::encode(d.salt), row["salt_hex"].as_str().unwrap());
            let proof: Vec<String> = d.siblings.iter().map(hex::encode).collect();
            let recorded: Vec<&str> = row["proof_hex"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p.as_str().unwrap())
                .collect();
            assert_eq!(proof, recorded);
        }

        let records: Vec<&[u8]> = bodies.iter().map(Vec::as_slice).collect();
        let fresh = prepare_content_with_fresh_salts(&header(), &records).unwrap();
        let fresh_disclosures = check_against_reference(&fresh, &names);
        assert_eq!(fresh.fact_count(), old.fact_count());
        for (old_d, fresh_d) in old_disclosures.iter().zip(&fresh_disclosures) {
            assert_eq!(fresh_d.record, old_d.record);
            assert_eq!(fresh_d.index, old_d.index);
            assert_eq!(fresh_d.siblings.len(), old_d.siblings.len());
            assert_ne!(fresh_d.salt, old_d.salt);
        }
        if rows.is_empty() {
            assert_eq!(fresh.root_digest(), recorded_root);
            assert_eq!(recorded_root, EMPTY_ROOT_DIGEST);
        } else {
            assert_ne!(fresh.root_digest(), recorded_root);
        }
        groups += 1;
    }
    assert_eq!(groups, 10);
}

#[test]
fn error_type_is_a_plain_std_error_without_salt_material() {
    let error = rejected(&[b"{"]);
    assert_eq!(
        error,
        ContentProductionError::from(ContentError::InvalidFactJson)
    );
    assert_eq!(
        error.to_string(),
        "retained-content preparation failed: InvalidFactJson"
    );
    assert_eq!(
        ContentProductionError::RandomnessUnavailable.to_string(),
        "operating-system randomness unavailable; no content block prepared"
    );
    let boxed: Box<dyn std::error::Error + Send + Sync + 'static> = Box::new(error);
    assert!(boxed.source().is_none());
    let copied = error;
    assert_eq!(copied, error);
    assert_ne!(
        ContentProductionError::RandomnessUnavailable,
        content(ContentError::ReusedSalt)
    );
}
