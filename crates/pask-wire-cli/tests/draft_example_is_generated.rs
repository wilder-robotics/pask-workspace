// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Wilder Management Inc. (d/b/a Wilder Robotics) <rob@wilder-robotics.com>
// pask-wire-cli is licensed Apache-2.0. See LICENSING.md.

//! Asserts the Internet-Draft's example payload is byte-identical to the
//! example the reference implementation emits.
//!
//! This is the structural guard against document-implementation drift. The
//! `-00` revision shipped a hand-written figure containing unquoted
//! placeholders, so it was never parseable JSON and nothing in the build could
//! observe that three of its attestation members no longer matched the code.
//!
//! If this test fails, do not edit the document by hand. Run
//! `cargo run -p pask-wire --features alloc --example draft07_payload` and paste the output.
//! The CLI's `canonical-example` command intentionally continues to emit the 0.5
//! example when no `--profile` is given. `--profile 0.7` prints this same figure.
//!
//! The document under test is the one `docs/current-draft.json` selects, and
//! its size and SHA-256 are verified before the figure is read. The active
//! revision displays the figure folded per RFC 8792 so that no line is
//! overlong. This test unfolds that one figure, and nothing else, before the
//! exact comparison. The historical revision stays in the tree unchanged and
//! is not a fallback.

#[path = "common/draft_source.rs"]
mod draft_source;

const FIGURE_TITLE: &str = r#"{: title="Physical-Site Engagement Receipt payload"}"#;
const FENCE_OPEN: &str = "~~~ json\n";
const FENCE_CLOSE: &str = "\n~~~\n";

/// Returns the contents of the fenced JSON block that the figure title labels.
fn figure_body(draft: &str) -> &str {
    let title_at = draft
        .find(FIGURE_TITLE)
        .expect("the profile document labels its payload figure");
    let before = &draft[..title_at];
    let open_at = before
        .rfind(FENCE_OPEN)
        .expect("the payload figure is a fenced json block")
        + FENCE_OPEN.len();
    let close_at = before
        .rfind(FENCE_CLOSE)
        .expect("the payload figure's fence is closed");
    &before[open_at..close_at]
}

#[test]
fn draft_payload_figure_is_byte_identical_to_the_emitted_example() {
    let draft = draft_source::active_draft_text();
    let display = figure_body(&draft);
    let body = draft_source::unfold_rfc8792(display)
        .expect("the payload figure unfolds under its RFC 8792 header");

    // The active draft targets 0.7; validate against the 0.7 generator.
    // The 0.5/0.6 generators, fixtures and CLI default are preserved separately.
    let emitted = pask_wire::canonical_example_07().expect("the 0.7 canonical example emits");

    assert_eq!(
        body, emitted,
        "the profile document's payload figure has drifted from the reference \
         implementation. Regenerate it from `pask_wire::canonical_example_07()` \
         in `crates/pask-wire/src/canonical_example.rs`. \
         Do not edit the figure by hand."
    );
}

#[test]
fn the_unfolded_figure_has_the_recorded_size_and_hash() {
    let draft = draft_source::active_draft_text();
    let body = draft_source::unfold_rfc8792(figure_body(&draft)).unwrap();
    // Each line LF-terminated, which is how the figure's lines are stored.
    let terminated = format!("{body}\n");
    assert_eq!(terminated.len(), draft_source::UNFOLDED_FIGURE_BYTES);
    assert_eq!(
        pask_wire::sha256_prefixed(terminated.as_bytes()),
        draft_source::UNFOLDED_FIGURE_HASH
    );
    pask_wire::Payload::from_json(body.as_bytes())
        .expect("the unfolded figure validates as a payload");
}

#[test]
fn the_displayed_figure_is_folded_and_has_no_overlong_line() {
    let draft = draft_source::active_draft_text();
    let display = figure_body(&draft);
    assert!(display.starts_with(&format!("{}\n\n{{\n", draft_source::FOLD_HEADER)));
    assert!(
        display
            .lines()
            .all(|line| line.chars().count() <= draft_source::DISPLAY_COLUMNS)
    );
    // The display is not itself JSON: it has to be unfolded first.
    assert!(pask_wire::Payload::from_json(display.as_bytes()).is_err());
}

#[test]
fn a_changed_unfolded_value_is_not_the_emitted_example() {
    let draft = draft_source::active_draft_text();
    let emitted = pask_wire::canonical_example_07().unwrap();
    for (from, to) in [
        ("\"seq\": 0", "\"seq\": 1"),
        ("978d2fede70bde4a1bb", "978d2fede70bde4a1bc"),
        ("\"teeClass\": \"arm.cca\"", "\"teeClass\": \"arm.CCA\""),
    ] {
        let changed = figure_body(&draft).replacen(from, to, 1);
        assert_ne!(changed, figure_body(&draft), "{from} did not apply");
        let body = draft_source::unfold_rfc8792(&changed).unwrap();
        assert_ne!(body, emitted, "{from}");
    }
}

#[test]
fn a_figure_without_its_fold_header_is_refused() {
    let draft = draft_source::active_draft_text();
    let display = figure_body(&draft);
    let header = format!("{}\n\n", draft_source::FOLD_HEADER);
    let stripped = display.strip_prefix(&header).unwrap();
    assert!(draft_source::unfold_rfc8792(stripped).is_err());
    let other = display.replacen("RFC 8792", "RFC 7994", 1);
    assert!(draft_source::unfold_rfc8792(&other).is_err());
}

#[test]
fn the_emitted_example_is_parseable_json() {
    let emitted = pask_wire::canonical_example_07().expect("the 0.7 canonical example emits");
    pask_wire::Payload::from_json(emitted.as_bytes())
        .expect("the emitted 0.7 example validates as a payload");
}
