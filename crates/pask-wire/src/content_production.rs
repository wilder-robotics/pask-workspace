// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Wilder Management Inc. (d/b/a Wilder Robotics)
//! Retained-content preparation with freshly drawn salts. `std` only.
//!
//! [`prepare_content_with_fresh_salts`] draws one 32-octet salt per record from
//! the operating-system random source and passes the record and salt pairs to
//! the existing [`prepare_content`]. The construction identifier, scope, domain
//! bytes, hash formula, ordering, limits and record validation are the ones in
//! [`proposed_content`](crate::proposed_content); none is restated or changed
//! here.
//!
//! This is a library capability. It does not sign, register, store, serialize
//! or transmit anything, and it is not used by a site issuer. Acquiring the
//! records and keeping the prepared block and its undisclosed salts
//! confidential remain with the caller.

use crate::proposed_content::{
    ContentError, ContentHeader, MAX_FACTS, PreparedContent, SaltedFact, prepare_content,
};
use alloc::vec::Vec;
use rand_core::{OsRng, RngCore};

/// Salt width in octets. Fixed by the construction, not configurable.
const SALT_LEN: usize = 32;

/// Why [`prepare_content_with_fresh_salts`] returned no prepared block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentProductionError {
    /// The operating-system random source did not supply a salt. No block was
    /// prepared and no substitute salt was used. The source's own error detail
    /// is not carried.
    RandomnessUnavailable,
    /// An existing retained-content error, with its existing meaning.
    /// [`ContentError::ReusedSalt`] is also returned when a drawn salt equals
    /// an earlier salt drawn for the same attempted block.
    Content(ContentError),
}

impl From<ContentError> for ContentProductionError {
    fn from(error: ContentError) -> Self {
        Self::Content(error)
    }
}

impl core::fmt::Display for ContentProductionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::RandomnessUnavailable => {
                f.write_str("operating-system randomness unavailable; no content block prepared")
            }
            Self::Content(error) => write!(f, "retained-content preparation failed: {error:?}"),
        }
    }
}

impl std::error::Error for ContentProductionError {}

/// A salt draw that did not complete. Deliberately carries no detail.
struct DrawFailed;

/// The production salt source: one fallible draw from the operating system.
fn os_draw(salt: &mut [u8; SALT_LEN]) -> Result<(), DrawFailed> {
    OsRng.try_fill_bytes(salt).map_err(|_| DrawFailed)
}

/// Shared body. `draw` is called once per record, in input order, and is the
/// only way a salt enters the block. The unit tests script it; the public
/// function passes [`os_draw`].
fn prepare_with_draws<'a>(
    header: &ContentHeader<'_>,
    records: &[&'a [u8]],
    mut draw: impl FnMut(&mut [u8; SALT_LEN]) -> Result<(), DrawFailed>,
) -> Result<PreparedContent<'a>, ContentProductionError> {
    // Bound the count before any allocation or draw sized by the input.
    if records.len() > MAX_FACTS {
        return Err(ContentError::FactCountLimit.into());
    }
    let mut facts: Vec<SaltedFact<'a>> = Vec::with_capacity(records.len());
    for record in records {
        let mut salt = [0u8; SALT_LEN];
        if draw(&mut salt).is_err() {
            return Err(ContentProductionError::RandomnessUnavailable);
        }
        // A repeat is reported, never redrawn, incremented or derived around.
        if facts.iter().any(|earlier| earlier.salt == salt) {
            return Err(ContentError::ReusedSalt.into());
        }
        facts.push(SaltedFact { record, salt });
    }
    Ok(prepare_content(header, &facts)?)
}

/// Prepare a retained-content block from complete canonical fact records,
/// drawing a fresh salt for each record from the operating-system random source.
///
/// `records` are the caller's complete canonical JSON fact objects. They stay
/// borrowed and byte exact: nothing is canonicalized, reordered in place,
/// trimmed or rewritten, and members this crate does not interpret are
/// committed as supplied. The n-th draw is paired with the n-th record, and the
/// pairs are then validated and ordered by ASCII fact name by the existing
/// [`prepare_content`]. The returned [`PreparedContent`] is that function's
/// result, so `root`, `root_digest`, `fact_count` and `disclose` behave as
/// documented there.
///
/// Each salt is 32 octets from `rand_core` 0.6 `OsRng::try_fill_bytes`. There
/// is no seed parameter, no deterministic mode and no weaker fallback. Because
/// the salts are fresh, two calls with the same nonempty input are expected to
/// return different roots. An empty `records` slice makes no draw and returns
/// the existing empty-block root for the header.
///
/// # Errors
///
/// * [`ContentProductionError::RandomnessUnavailable`] if any draw fails. No
///   block is returned and no further draw is attempted.
/// * [`ContentProductionError::Content`] with [`ContentError::FactCountLimit`]
///   if more than [`MAX_FACTS`] records are supplied. This is checked first,
///   before any draw, so it is reported ahead of a header error on the same
///   call.
/// * [`ContentProductionError::Content`] with [`ContentError::ReusedSalt`] if a
///   draw equals an earlier draw for this block. The call fails at that draw;
///   it does not retry.
/// * [`ContentProductionError::Content`] with any other [`ContentError`] that
///   [`prepare_content`] returns for the header or the records, unchanged.
///   Salts are drawn before that validation runs, so a call rejected for its
///   records or header may already have consumed draws.
///
/// # Limits
///
/// This function does not test or certify entropy, and it keeps no record of
/// salts across calls: avoiding reuse between blocks rests on the operating
/// system's randomness, not on a registry. It does not select or check a
/// vocabulary, evaluate fact constraints, compare evidence, or establish that a
/// recorded value is true. It performs no file, network, signing or
/// registration operation and produces no serialized container. Salt buffers
/// are not zeroized on drop, and the existing `Debug` output of
/// [`PreparedContent`] includes salt octets, so a caller that must keep
/// undisclosed salts out of logs should not log that value.
pub fn prepare_content_with_fresh_salts<'a>(
    header: &ContentHeader<'_>,
    records: &[&'a [u8]],
) -> Result<PreparedContent<'a>, ContentProductionError> {
    prepare_with_draws(header, records, os_draw)
}

#[cfg(test)]
mod tests {
    //! Injected-source tests. Every salt below that is not produced by
    //! `os_draw` is a SYNTHETIC FIXED TEST SALT. Such salts exercise pairing,
    //! ordering and failure handling only; they are not production salt
    //! generation and say nothing about unpredictability.

    use super::*;
    use crate::proposed_content::{CONSTRUCTION, DisclosedFact, SCOPE, verify_content_disclosures};
    use alloc::{format, string::String, vec};
    use core::cell::Cell;
    use sha2::{Digest, Sha256};

    const VOCAB: &str = "sha256:030cd709841fc057ba76f2568d44401b36d8ce823369756e11e2989309d4468d";

    fn header() -> ContentHeader<'static> {
        ContentHeader {
            construction: CONSTRUCTION,
            scope: SCOPE,
            vocabulary_digest: VOCAB,
        }
    }

    fn unhex<const N: usize>(text: &str) -> [u8; N] {
        hex::decode(text).unwrap().try_into().unwrap()
    }

    /// One scripted step of the private salt source.
    #[derive(Clone, Copy)]
    enum Step {
        Salt([u8; SALT_LEN]),
        Fail,
    }

    /// A draw source that replays `steps` in order and counts its calls. A call
    /// past the end of the script panics, so an unexpected extra draw fails the
    /// test instead of passing unnoticed.
    fn scripted<'s>(
        steps: &'s [Step],
        calls: &'s Cell<usize>,
    ) -> impl FnMut(&mut [u8; SALT_LEN]) -> Result<(), DrawFailed> + 's {
        move |salt| {
            let n = calls.get();
            calls.set(n + 1);
            match steps.get(n).copied().expect("draw past the scripted end") {
                Step::Salt(bytes) => {
                    *salt = bytes;
                    Ok(())
                }
                Step::Fail => Err(DrawFailed),
            }
        }
    }

    /// SYNTHETIC FIXED TEST SALT: octets `first, first + 1, ...`.
    fn counting_salt(first: u8) -> [u8; SALT_LEN] {
        core::array::from_fn(|i| first.wrapping_add(i as u8))
    }

    fn sample_record(index: usize) -> String {
        format!(
            r#"{{"assertedBy":"site-policy","basis":"declared","name":"sample.fact-{index:03}","value":{index}}}"#
        )
    }

    // ---- Independent recomputation of Figure 2 (Section 5.3), written from
    // ---- the draft text with SHA-256 only. It shares no code with
    // ---- `proposed_content`.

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
        let v: [u8; 32] = unhex(&VOCAB[7..]);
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

    fn ref_tree(header: &[u8; 32], leaves: &[[u8; 32]]) -> [u8; 32] {
        match leaves.len() {
            0 => h(&[&[0x02], header]),
            1 => leaves[0],
            n => {
                let mut k = 1;
                while k * 2 < n {
                    k *= 2;
                }
                h(&[
                    &[0x03],
                    &ref_tree(header, &leaves[..k]),
                    &ref_tree(header, &leaves[k..]),
                ])
            }
        }
    }

    fn ref_root(header: &[u8; 32], leaves: &[[u8; 32]]) -> [u8; 32] {
        h(&[&[0x04], header, &ref_tree(header, leaves)])
    }

    // ---- Labeled synthetic case. Records are given in an input order that is
    // ---- not name order. Expected values were calculated outside this crate
    // ---- with Python `hashlib` from Figure 2 and are pinned here as hex.

    const UNIT_MODEL: &[u8] =
        br#"{"assertedBy":"site-policy","basis":"declared","name":"unit.model","value":"synthetic-unit"}"#;
    const RATED_FORCE: &[u8] = br#"{"assertedBy":"operator-entered","basis":"declared","extra":{"kept":[1,null,true]},"name":"limits.rated-force","unit":"N","value":50}"#;
    const EVENT_INSTANT: &[u8] = br#"{"assertedBy":"appliance-measured","basis":"measured","name":"scene.event-instant","value":"2026-12-12T00:00:00Z"}"#;

    /// Input order: unit.model, limits.rated-force, scene.event-instant.
    const SYNTHETIC_INPUT: [&[u8]; 3] = [UNIT_MODEL, RATED_FORCE, EVENT_INSTANT];

    /// (name, input position, committed index, leaf, proof) in committed order.
    const SYNTHETIC_EXPECTED: [(&str, usize, u32, &str, &[&str]); 3] = [
        (
            "limits.rated-force",
            1,
            0,
            "9bae94624ea5df58eea2f913e56789e9ca1ec2344df88dae700eadcf6ac8ef05",
            &[
                "be5a71f11856e91a1738a1dd47325693b73b36384f56770282713ca2f6e0b946",
                "c4a2bee9cef62fc9b14d852f2296761aecffbd839cae054681f0c989ef2cd2f9",
            ],
        ),
        (
            "scene.event-instant",
            2,
            1,
            "be5a71f11856e91a1738a1dd47325693b73b36384f56770282713ca2f6e0b946",
            &[
                "9bae94624ea5df58eea2f913e56789e9ca1ec2344df88dae700eadcf6ac8ef05",
                "c4a2bee9cef62fc9b14d852f2296761aecffbd839cae054681f0c989ef2cd2f9",
            ],
        ),
        (
            "unit.model",
            0,
            2,
            "c4a2bee9cef62fc9b14d852f2296761aecffbd839cae054681f0c989ef2cd2f9",
            &["ea92719c8006c913bbaf4e40f70aa21f57a934a7f0f2681228d6e31735830ca0"],
        ),
    ];
    const SYNTHETIC_HEADER_HASH: &str =
        "e808c5cfb0622ed9028e46e00d3839902344a50dc975c921be271a75b07af5c3";
    const SYNTHETIC_ROOT: &str = "a9fa7d8ddf632a1545c0160eb1dcd17695cb7f6b1177352587d7ba01224bcf19";
    const EMPTY_ROOT: &str = "e842b402c8871fee89a303465c2c2c6a00a5630834f8fe1b2243c10c474df107";

    fn synthetic_salts() -> [[u8; SALT_LEN]; 3] {
        [
            counting_salt(0x00),
            counting_salt(0x20),
            counting_salt(0x40),
        ]
    }

    #[test]
    fn scripted_salts_match_pinned_independent_leaf_root_and_disclosure() {
        let salts = synthetic_salts();
        let steps = salts.map(Step::Salt);
        let calls = Cell::new(0);
        let block =
            prepare_with_draws(&header(), &SYNTHETIC_INPUT, scripted(&steps, &calls)).unwrap();
        assert_eq!(calls.get(), 3);
        assert_eq!(block.fact_count(), 3);
        assert_eq!(block.root(), unhex::<32>(SYNTHETIC_ROOT));
        assert_eq!(block.root_digest(), format!("sha256:{SYNTHETIC_ROOT}"));

        let header_hash: [u8; 32] = unhex(SYNTHETIC_HEADER_HASH);
        assert_eq!(ref_header(3), header_hash);
        let mut leaves = Vec::new();
        let mut disclosures = Vec::new();
        for (name, input_position, index, leaf_hex, proof_hex) in SYNTHETIC_EXPECTED {
            let d = block.disclose(name).unwrap();
            // The n-th draw stayed with the n-th input record through sorting.
            assert_eq!(d.record, SYNTHETIC_INPUT[input_position]);
            assert_eq!(d.salt, salts[input_position]);
            assert_eq!(d.index, index);
            let expected_proof: Vec<[u8; 32]> = proof_hex.iter().map(|p| unhex(p)).collect();
            assert_eq!(d.siblings, expected_proof);
            // Pinned leaf equals the in-test recomputation from the disclosure.
            let leaf = ref_leaf(&header_hash, u64::from(d.index), &d.salt, d.record);
            assert_eq!(leaf, unhex::<32>(leaf_hex));
            leaves.push(leaf);
            disclosures.push(d);
        }
        assert_eq!(ref_root(&header_hash, &leaves), block.root());
        let report =
            verify_content_disclosures(&block.root_digest(), &header(), 3, &disclosures).unwrap();
        assert_eq!(report.membership, "MATCHED");
        assert_eq!(report.disclosure, "ALL_COMMITTED_SLOTS");
    }

    #[test]
    fn scripted_fixture_salts_reproduce_the_existing_independent_vectors() {
        // The existing table was generated independently of the Rust code. Its
        // salts are synthetic. Feeding them through the scripted source, in the
        // table's order and in reverse, must reproduce every recorded value.
        let table: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/proposed07/content-tree-v1.json"
        ))
        .unwrap();
        assert_eq!(table["vocabulary_digest"], VOCAB);
        let mut groups = 0;
        for group in table["groups"].as_array().unwrap() {
            let rows = group["facts"].as_array().unwrap();
            let bodies: Vec<Vec<u8>> = rows
                .iter()
                .map(|row| hex::decode(row["canonical_hex"].as_str().unwrap()).unwrap())
                .collect();
            let salts: Vec<[u8; SALT_LEN]> = rows
                .iter()
                .map(|row| unhex(row["salt_hex"].as_str().unwrap()))
                .collect();
            for reversed in [false, true] {
                let mut records: Vec<&[u8]> = bodies.iter().map(Vec::as_slice).collect();
                let mut steps: Vec<Step> = salts.iter().copied().map(Step::Salt).collect();
                if reversed {
                    records.reverse();
                    steps.reverse();
                }
                let calls = Cell::new(0);
                let block =
                    prepare_with_draws(&header(), &records, scripted(&steps, &calls)).unwrap();
                assert_eq!(calls.get(), rows.len());
                assert_eq!(block.root_digest(), group["root_digest"].as_str().unwrap());
                assert_eq!(
                    u64::from(block.fact_count()),
                    group["count"].as_u64().unwrap()
                );
                let header_hash: [u8; 32] = unhex(group["header_hash"].as_str().unwrap());
                assert_eq!(ref_header(rows.len() as u64), header_hash);
                for (row, (body, salt)) in rows.iter().zip(bodies.iter().zip(&salts)) {
                    let d = block
                        .disclose(row["fact"]["name"].as_str().unwrap())
                        .unwrap();
                    assert_eq!(d.record, body.as_slice());
                    assert_eq!(&d.salt, salt);
                    assert_eq!(u64::from(d.index), row["index"].as_u64().unwrap());
                    let proof: Vec<[u8; 32]> = row["proof_hex"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|p| unhex(p.as_str().unwrap()))
                        .collect();
                    assert_eq!(d.siblings, proof);
                    assert_eq!(
                        ref_leaf(&header_hash, u64::from(d.index), &d.salt, d.record),
                        unhex::<32>(row["leaf_hex"].as_str().unwrap())
                    );
                }
            }
            groups += 1;
        }
        assert_eq!(groups, 10);
    }

    #[test]
    fn nth_draw_stays_with_nth_record_when_sorting_moves_it() {
        // Input in descending name order, so every pair moves.
        let bodies: Vec<String> = (0..7).rev().map(sample_record).collect();
        let records: Vec<&[u8]> = bodies.iter().map(String::as_bytes).collect();
        let salts: Vec<[u8; SALT_LEN]> = (0..7u8).map(|n| counting_salt(n * 0x10)).collect();
        let steps: Vec<Step> = salts.iter().copied().map(Step::Salt).collect();
        let calls = Cell::new(0);
        let block = prepare_with_draws(&header(), &records, scripted(&steps, &calls)).unwrap();
        assert_eq!(calls.get(), 7);
        for (position, record) in records.iter().enumerate() {
            // Input position p holds sample.fact-(6-p), committed at index 6-p.
            let d = block
                .disclose(&format!("sample.fact-{:03}", 6 - position))
                .unwrap();
            assert_eq!(d.index as usize, 6 - position);
            assert_eq!(d.salt, salts[position]);
            assert_eq!(d.record.as_ptr(), record.as_ptr());
            assert_eq!(d.record.len(), record.len());
        }
    }

    #[test]
    fn first_draw_failure_returns_no_block_and_stops() {
        let steps = [Step::Fail];
        let calls = Cell::new(0);
        let result = prepare_with_draws(&header(), &SYNTHETIC_INPUT, scripted(&steps, &calls));
        assert_eq!(
            result.err(),
            Some(ContentProductionError::RandomnessUnavailable)
        );
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn later_draw_failure_returns_no_block_and_does_not_fall_back() {
        // The third step would succeed if the helper retried or kept going.
        let steps = [
            Step::Salt(counting_salt(1)),
            Step::Fail,
            Step::Salt(counting_salt(2)),
            Step::Salt(counting_salt(3)),
        ];
        let calls = Cell::new(0);
        let result = prepare_with_draws(&header(), &SYNTHETIC_INPUT, scripted(&steps, &calls));
        assert_eq!(
            result.err(),
            Some(ContentProductionError::RandomnessUnavailable)
        );
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn failure_on_the_last_of_the_maximum_count_returns_no_block() {
        let bodies: Vec<String> = (0..MAX_FACTS).map(sample_record).collect();
        let records: Vec<&[u8]> = bodies.iter().map(String::as_bytes).collect();
        let mut steps: Vec<Step> = (0..MAX_FACTS - 1)
            .map(|n| {
                let mut salt = [0u8; SALT_LEN];
                salt[..8].copy_from_slice(&(n as u64).to_be_bytes());
                Step::Salt(salt)
            })
            .collect();
        steps.push(Step::Fail);
        let calls = Cell::new(0);
        let result = prepare_with_draws(&header(), &records, scripted(&steps, &calls));
        assert_eq!(
            result.err(),
            Some(ContentProductionError::RandomnessUnavailable)
        );
        assert_eq!(calls.get(), MAX_FACTS);
    }

    #[test]
    fn duplicate_draw_fails_at_that_draw_without_retry_or_substitution() {
        // Adjacent repeat: the second draw equals the first.
        let repeated = counting_salt(7);
        let steps = [
            Step::Salt(repeated),
            Step::Salt(repeated),
            Step::Salt(counting_salt(9)),
        ];
        let calls = Cell::new(0);
        let result = prepare_with_draws(&header(), &SYNTHETIC_INPUT, scripted(&steps, &calls));
        assert_eq!(
            result.err(),
            Some(ContentProductionError::Content(ContentError::ReusedSalt))
        );
        assert_eq!(calls.get(), 2);

        // Non-adjacent repeat: the third of five draws equals the first.
        let bodies: Vec<String> = (0..5).map(sample_record).collect();
        let records: Vec<&[u8]> = bodies.iter().map(String::as_bytes).collect();
        let steps = [
            Step::Salt(repeated),
            Step::Salt(counting_salt(8)),
            Step::Salt(repeated),
            Step::Salt(counting_salt(9)),
            Step::Salt(counting_salt(10)),
        ];
        let calls = Cell::new(0);
        let result = prepare_with_draws(&header(), &records, scripted(&steps, &calls));
        assert_eq!(
            result.err(),
            Some(ContentProductionError::Content(ContentError::ReusedSalt))
        );
        assert_eq!(calls.get(), 3);
    }

    #[test]
    fn salts_differing_in_one_octet_are_not_treated_as_a_repeat() {
        let first = counting_salt(0);
        let mut second = first;
        second[SALT_LEN - 1] ^= 1;
        let mut third = first;
        third[0] ^= 0x80;
        let steps = [Step::Salt(first), Step::Salt(second), Step::Salt(third)];
        let calls = Cell::new(0);
        let block =
            prepare_with_draws(&header(), &SYNTHETIC_INPUT, scripted(&steps, &calls)).unwrap();
        assert_eq!(block.fact_count(), 3);
        assert_eq!(calls.get(), 3);
    }

    #[test]
    fn zero_facts_make_zero_draws_and_keep_the_existing_empty_root() {
        // An empty script panics on any call, and a failing source would fail.
        let calls = Cell::new(0);
        let block = prepare_with_draws(&header(), &[], scripted(&[], &calls)).unwrap();
        assert_eq!(calls.get(), 0);
        let failing =
            prepare_with_draws(&header(), &[], |_: &mut [u8; SALT_LEN]| Err(DrawFailed)).unwrap();
        for prepared in [&block, &failing] {
            assert_eq!(prepared.fact_count(), 0);
            assert_eq!(prepared.root(), unhex::<32>(EMPTY_ROOT));
            assert_eq!(prepared.root(), ref_root(&ref_header(0), &[]));
            assert_eq!(
                prepared.root(),
                prepare_content(&header(), &[]).unwrap().root()
            );
        }
        let report = verify_content_disclosures(&block.root_digest(), &header(), 0, &[]).unwrap();
        assert_eq!(report.membership, "MATCHED");
    }

    #[test]
    fn count_above_the_limit_rejects_before_any_draw() {
        let bodies: Vec<String> = (0..MAX_FACTS + 1).map(sample_record).collect();
        let records: Vec<&[u8]> = bodies.iter().map(String::as_bytes).collect();
        let calls = Cell::new(0);
        let result = prepare_with_draws(&header(), &records, scripted(&[], &calls));
        assert_eq!(
            result.err(),
            Some(ContentProductionError::Content(
                ContentError::FactCountLimit
            ))
        );
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn maximum_count_draws_once_per_record() {
        let bodies: Vec<String> = (0..MAX_FACTS).map(sample_record).collect();
        let records: Vec<&[u8]> = bodies.iter().map(String::as_bytes).collect();
        let steps: Vec<Step> = (0..MAX_FACTS)
            .map(|n| {
                let mut salt = [0u8; SALT_LEN];
                salt[..8].copy_from_slice(&(n as u64).to_be_bytes());
                Step::Salt(salt)
            })
            .collect();
        let calls = Cell::new(0);
        let block = prepare_with_draws(&header(), &records, scripted(&steps, &calls)).unwrap();
        assert_eq!(calls.get(), MAX_FACTS);
        assert_eq!(block.fact_count() as usize, MAX_FACTS);
        assert_eq!(block.disclose("sample.fact-255").unwrap().siblings.len(), 8);
    }

    #[test]
    fn existing_content_errors_pass_through_with_their_meaning() {
        let salts = [Step::Salt(counting_salt(1)), Step::Salt(counting_salt(2))];
        let good = sample_record(0);
        let cases: [(&[&[u8]], ContentError); 4] = [
            (
                &[good.as_bytes(), good.as_bytes()],
                ContentError::DuplicateFactName,
            ),
            (&[b"{"], ContentError::InvalidFactJson),
            (
                &[br#"{ "assertedBy":"site-policy","basis":"declared","name":"unit.model","value":0}"#],
                ContentError::NonCanonicalFact,
            ),
            (
                &[br#"{"assertedBy":"site-policy","basis":"declared","name":"unit.model","value":9007199254740992}"#],
                ContentError::UnsupportedNumber,
            ),
        ];
        for (records, expected) in cases {
            let calls = Cell::new(0);
            let result = prepare_with_draws(&header(), records, scripted(&salts, &calls));
            assert_eq!(
                result.err(),
                Some(ContentProductionError::Content(expected))
            );
            // Record validation is the existing function's; it runs after the draws.
            assert_eq!(calls.get(), records.len());
        }
        let wrong_scope = ContentHeader {
            scope: "PRESENTED_LATER",
            ..header()
        };
        let calls = Cell::new(0);
        let result = prepare_with_draws(&wrong_scope, &[good.as_bytes()], scripted(&salts, &calls));
        assert_eq!(
            result.err(),
            Some(ContentProductionError::Content(ContentError::InvalidScope))
        );
    }

    #[test]
    fn error_values_carry_no_salt_octets_and_convert_from_content_errors() {
        assert_eq!(
            ContentProductionError::from(ContentError::ReusedSalt),
            ContentProductionError::Content(ContentError::ReusedSalt)
        );
        assert_eq!(
            format!("{}", ContentProductionError::RandomnessUnavailable),
            "operating-system randomness unavailable; no content block prepared"
        );
        assert_eq!(
            format!(
                "{}",
                ContentProductionError::Content(ContentError::ReusedSalt)
            ),
            "retained-content preparation failed: ReusedSalt"
        );
        // Both variants are data-free with respect to salts: the type is `Copy`
        // and no larger than the content error it wraps plus a discriminant.
        assert!(
            core::mem::size_of::<ContentProductionError>()
                <= 2 * core::mem::size_of::<ContentError>()
        );
        let boxed: std::boxed::Box<dyn std::error::Error> =
            std::boxed::Box::new(ContentProductionError::RandomnessUnavailable);
        assert!(boxed.source().is_none());
    }

    // ---- The operating-system source. Differences between draws are a wiring
    // ---- check that the production path is not a constant or a counter. They
    // ---- are not a measurement of entropy.

    #[test]
    fn os_draw_fills_thirty_two_octets_and_successive_draws_differ() {
        let mut draws = vec![[0u8; SALT_LEN]; 8];
        for salt in &mut draws {
            assert!(os_draw(salt).is_ok(), "operating-system random source");
        }
        for (i, salt) in draws.iter().enumerate() {
            assert_ne!(salt, &[0u8; SALT_LEN]);
            assert!(draws[..i].iter().all(|earlier| earlier != salt));
        }
    }

    #[test]
    fn production_entry_point_reaches_the_os_source() {
        let first = prepare_content_with_fresh_salts(&header(), &SYNTHETIC_INPUT).unwrap();
        let second = prepare_content_with_fresh_salts(&header(), &SYNTHETIC_INPUT).unwrap();
        // Not the scripted values, and not repeated between calls.
        assert_ne!(first.root(), unhex::<32>(SYNTHETIC_ROOT));
        assert_ne!(first.root(), second.root());
        let mut seen: Vec<[u8; SALT_LEN]> = Vec::new();
        for block in [&first, &second] {
            let mut disclosures: Vec<DisclosedFact<'_>> = Vec::new();
            for (name, input_position, index, _, _) in SYNTHETIC_EXPECTED {
                let d = block.disclose(name).unwrap();
                assert_eq!(d.record, SYNTHETIC_INPUT[input_position]);
                assert_eq!(d.index, index);
                assert_ne!(d.salt, [0u8; SALT_LEN]);
                assert!(!synthetic_salts().contains(&d.salt));
                assert!(!seen.contains(&d.salt));
                seen.push(d.salt);
                disclosures.push(d);
            }
            let report =
                verify_content_disclosures(&block.root_digest(), &header(), 3, &disclosures)
                    .unwrap();
            assert_eq!(report.membership, "MATCHED");
        }
        assert_eq!(seen.len(), 6);
    }
}
