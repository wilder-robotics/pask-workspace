// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Wilder Management Inc. (d/b/a Wilder Robotics)
//! Every fenced block is explicitly accounted for: one generated payload,
//! 48 complete vocabulary definitions, and four exact explanatory fragments.
//! Row meanings/global string annotations are losslessly reconstructed from
//! adjacent prose. An arbitrary JSON/text fence is never silently skipped.
//!
//! The document checked is the one `docs/current-draft.json` selects, after
//! its size and SHA-256 have been verified. The payload figure, and only that
//! figure, is displayed folded per RFC 8792; it is unfolded before the same
//! exact comparison as before. The other 52 blocks are compared as written.
//! Mutation tests call `check_draft` on altered text directly, so the outer
//! hash gate cannot stand in for a content check that has stopped working.

#[path = "common/draft_source.rs"]
mod draft_source;

use draft_source::DISPLAY_COLUMNS;
use serde_json::Value;
use std::{collections::BTreeMap, fs, path::PathBuf};

const EXPECTED_BLOCK_COUNT: usize = 53;
const FIGURE_TITLE: &str = r#"{: title="Physical-Site Engagement Receipt payload"}"#;
const V1_PATH: &str = "schemas/proposed/pser-0.7/content-vocabulary.json";
const V2_PATH: &str = "schemas/proposed/pser-0.7/content-vocabulary-v2-candidate.json";
const V1_HASH: &str = "sha256:030cd709841fc057ba76f2568d44401b36d8ce823369756e11e2989309d4468d";
const V2_HASH: &str = "sha256:2fb4e3a099003638d318333dee66fe2b710fb39b6dec78f570f6ecf31592a248";
const ANNOTATIONS: [&str; 3] = ["numbers", "operatorPseudonym", "remoteOrigin"];

// These bodies are explanatory, not complete Payload instances. Exact text
// and language are pinned so a marker hidden inside a changed block is not an
// exemption. Changing one needs a corresponding reviewed test change.
const EXPLANATORY: &[(&str, &str, &str)] = &[
    (
        "content-hash-formulas",
        "text",
        r###"H = SHA-256(D || 0x00 || U64(N) ||
            U64(len(C)) || C || U64(len(S)) || S || V)

L_i = SHA-256(D || 0x01 || H || U64(i) || salt_i ||
              U64(len(F_i)) || F_i)

Empty(H) = SHA-256(D || 0x02 || H)
Node(A, B) = SHA-256(D || 0x03 || A || B)
Root = SHA-256(D || 0x04 || H || Tree(L_0, ..., L_(N-1)))"###,
    ),
    (
        "content-evidence-digest-fragment",
        "json",
        r###"{"digest":"sha256:<64 lowercase hexadecimal digits>"}"###,
    ),
    (
        "content-evidence-pointer-fragment",
        "json",
        r###"{"pointer":"<nonempty locator of at most 2048 UTF-8 octets>"}"###,
    ),
    (
        "corrective-report-illustration",
        "",
        r###"Corrective statement C1, challenging original O1
Declared kind: CHALLENGE
C1 signature: verified
O1 signature: verified
C1 inclusion evidence: verified under accepted service key
Signing-key relationship C1/O1: same verified public key
Kind consistency: failed - same-key CHALLENGE
Organizational independence: not established by these checks
Effect on O1: no automatic invalidation or modification
Local policy: evaluated separately"###,
    ),
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn draft_text() -> String {
    draft_source::active_draft_text()
}

fn vocabularies() -> (Value, Value) {
    let one = fs::read(root().join(V1_PATH)).unwrap();
    let two = fs::read(root().join(V2_PATH)).unwrap();
    assert_eq!(pask_wire::sha256_prefixed(&one), V1_HASH);
    assert_eq!(pask_wire::sha256_prefixed(&two), V2_HASH);
    let one: Value = serde_json::from_slice(&one).unwrap();
    let two: Value = serde_json::from_slice(&two).unwrap();
    assert_eq!(one["facts"].as_array().unwrap().len(), 46);
    assert_eq!(two["facts"].as_array().unwrap().len(), 47);
    assert_eq!(
        one["facts"].as_array().unwrap(),
        &two["facts"].as_array().unwrap()[..46]
    );
    for name in ["assertedBy", "basis", "globalRules", "remoteOrigin"] {
        assert_eq!(one[name], two[name]);
    }
    (one, two)
}

#[derive(Debug)]
struct Block {
    id: String,
    info: String,
    body: String,
    preceding: String,
    line: usize,
}

fn fenced_blocks(draft: &str) -> Result<Vec<Block>, String> {
    let lines: Vec<_> = draft.lines().collect();
    let mut index = 0;
    let mut blocks = Vec::new();
    while index < lines.len() {
        let raw = lines[index];
        if raw.trim_start().starts_with("```") {
            return Err(format!("backtick fence at line {}", index + 1));
        }
        if !raw.trim_start().starts_with("~~~") {
            index += 1;
            continue;
        }
        if !raw.starts_with("~~~") {
            return Err(format!("indented fence at line {}", index + 1));
        }
        let info = raw[3..].trim();
        if !["", "json", "text"].contains(&info) {
            return Err(format!("unsupported fence language {info}"));
        }
        let start = index;
        let before = lines[..start].join("\n");
        let preceding = before
            .trim_end()
            .rsplit("\n\n")
            .next()
            .unwrap_or("")
            .lines()
            .collect::<Vec<_>>()
            .join(" ");
        index += 1;
        let body_start = index;
        while index < lines.len() && lines[index] != "~~~" {
            if lines[index].trim_start().starts_with("~~~")
                || lines[index].trim_start().starts_with("```")
            {
                return Err(format!("invalid fence terminator at {}", index + 1));
            }
            index += 1;
        }
        if index == lines.len() {
            return Err(format!("unclosed fence at {}", start + 1));
        }
        let body = lines[body_start..index].join("\n");
        let annotation = lines.get(index + 1).ok_or("unlabelled final block")?;
        let id = if *annotation == FIGURE_TITLE {
            "payload-example".to_string()
        } else {
            annotation
                .strip_prefix("{: #")
                .and_then(|s| s.strip_suffix('}'))
                .filter(|s| {
                    !s.is_empty()
                        && s.bytes()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                })
                .ok_or_else(|| format!("missing/invalid block identity at {}", index + 2))?
                .to_string()
        };
        blocks.push(Block {
            id,
            info: info.to_string(),
            body,
            preceding,
            line: start + 1,
        });
        index += 2;
    }
    Ok(blocks)
}

// xml2rfc's pinned text renderer indents this artwork by three columns.
// Reserve that margin instead of permitting a new 73-column rendered line.
const VOCABULARY_SOURCE_COLUMNS: usize = 69;

// Fixed JSON layout. Never split a string token. A trailing comma is a
// separate JSON token, so place it on the next line when that is the only
// way to fit the unchanged string. Complete-value and exact-display checks
// below still reject duplicate or changed members.
fn display_json(value: &Value) -> String {
    let json = serde_json::to_string_pretty(value).unwrap();
    let mut lines = Vec::new();
    for line in json.lines() {
        if line.chars().count() > VOCABULARY_SOURCE_COLUMNS {
            let (key, token) = line.split_once(": ").expect("a long pattern property");
            assert!(key.chars().count() < VOCABULARY_SOURCE_COLUMNS);
            lines.push(format!("{key}:"));
            if token.chars().count() > VOCABULARY_SOURCE_COLUMNS {
                let value_token = token.strip_suffix(',').expect("a trailing JSON comma");
                assert!(value_token.chars().count() <= VOCABULARY_SOURCE_COLUMNS);
                lines.push(value_token.to_string());
                lines.push(",".to_string());
            } else {
                lines.push(token.to_string());
            }
        } else {
            lines.push(line.to_string());
        }
    }
    lines.join("\n")
}

fn annotation(draft: &str, key: &str) -> Result<String, String> {
    let prefix = format!("Artifact annotation `{key}`: ");
    let found: Vec<_> = draft
        .split("\n\n")
        .filter_map(|p| p.strip_prefix(&prefix))
        .map(|p| p.lines().collect::<Vec<_>>().join(" "))
        .collect();
    if found.len() != 1 {
        return Err(format!(
            "expected one annotation {key}, got {}",
            found.len()
        ));
    }
    Ok(found[0].clone())
}

fn check_draft(draft: &str) -> Result<(), String> {
    let blocks = fenced_blocks(draft)?;
    if blocks.len() != EXPECTED_BLOCK_COUNT {
        return Err(format!(
            "expected {EXPECTED_BLOCK_COUNT} blocks, got {}",
            blocks.len()
        ));
    }
    let (_, vocab) = vocabularies();
    let mut expected: BTreeMap<String, (String, String, Option<String>)> = BTreeMap::new();
    expected.insert(
        "payload-example".into(),
        (
            "json".into(),
            pask_wire::canonical_example_07().map_err(|e| e.to_string())?,
            None,
        ),
    );
    for &(id, info, body) in EXPLANATORY {
        expected.insert(id.into(), (info.into(), body.into(), None));
    }
    let mut global = vocab.as_object().unwrap().clone();
    global.remove("version");
    global.remove("facts");
    let global_rules = global
        .get_mut("globalRules")
        .unwrap()
        .as_object_mut()
        .unwrap();
    for key in ANNOTATIONS {
        let text = global_rules.remove(key).unwrap();
        if annotation(draft, key)? != text.as_str().unwrap() {
            return Err(format!(
                "global annotation {key} differs from pinned artifact"
            ));
        }
    }
    expected.insert(
        "vocabulary-global-definition".into(),
        ("json".into(), display_json(&Value::Object(global)), None),
    );
    let mut expected_order = Vec::new();
    for row in vocab["facts"].as_array().unwrap() {
        let mut object = row.as_object().unwrap().clone();
        let name = row["name"].as_str().unwrap();
        let meaning = object
            .remove("meaning")
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
        let id = format!("vocabulary-rule-{}", name.replace('.', "-"));
        expected_order.push(id.clone());
        expected.insert(
            id,
            (
                "json".into(),
                display_json(&Value::Object(object)),
                Some(meaning),
            ),
        );
    }
    let mut actual_order = Vec::new();
    for block in blocks {
        let (info, body, meaning) = expected
            .remove(&block.id)
            .ok_or_else(|| format!("unknown or duplicate block {} at {}", block.id, block.line))?;
        // Only the payload figure is displayed folded. Every other block is
        // compared exactly as written, so a fold header anywhere else is a
        // difference, not something to unfold.
        let shown = if block.id == "payload-example" {
            draft_source::unfold_rfc8792(&block.body)
                .map_err(|error| format!("payload figure: {error}"))?
        } else {
            block.body.clone()
        };
        if block.info != info || shown != body {
            return Err(format!(
                "block {} differs from its complete checked definition",
                block.id
            ));
        }
        if let Some(wide) = block
            .body
            .lines()
            .find(|line| line.chars().count() > DISPLAY_COLUMNS)
        {
            return Err(format!(
                "block {} has an overlong display line: {wide}",
                block.id
            ));
        }
        if let Some(meaning) = meaning {
            if block.preceding != format!("Meaning: {meaning}") {
                return Err(format!(
                    "meaning for {} differs from pinned artifact",
                    block.id
                ));
            }
            actual_order.push(block.id.clone());
        }
        if block.id == "payload-example" {
            pask_wire::Payload::from_json(shown.as_bytes()).map_err(|e| e.to_string())?;
        } else if block.info == "json" {
            serde_json::from_str::<Value>(&block.body).map_err(|e| e.to_string())?;
        }
    }
    if !expected.is_empty() || actual_order != expected_order {
        return Err("missing definitions or changed vocabulary row order".into());
    }
    Ok(())
}

#[test]
fn every_fenced_block_and_all_rule_annotations_are_checked() {
    check_draft(&draft_text()).unwrap();
}

#[test]
fn expected_count_is_one_payload_48_rules_and_four_explanations() {
    assert_eq!(fenced_blocks(&draft_text()).unwrap().len(), 1 + 48 + 4);
}

#[test]
fn old_and_new_artifacts_remain_exact_and_legacy_rows_unchanged() {
    vocabularies();
}

#[test]
fn an_extra_unaccounted_block_fails_even_if_it_is_valid_json() {
    let mut text = draft_text();
    text.push_str("\n~~~ json\n{}\n~~~\n{: #unreviewed}\n");
    assert!(check_draft(&text).is_err());
}

#[test]
fn duplicate_block_identity_is_not_an_exemption() {
    let text = draft_text().replace(
        "{: #content-evidence-pointer-fragment}",
        "{: #content-evidence-digest-fragment}",
    );
    assert!(check_draft(&text).is_err());
}

#[test]
fn backtick_and_indented_fences_cannot_hide_examples() {
    assert!(check_draft(&draft_text().replacen("~~~ json", "```json", 1)).is_err());
    assert!(check_draft(&draft_text().replacen("~~~ json", "  ~~~ json", 1)).is_err());
}

#[test]
fn malformed_or_unclosed_fence_fails() {
    assert!(fenced_blocks("~~~ json\n{}\n").is_err());
    assert!(fenced_blocks("~~~ json\n{}\n~~~ wrong\n").is_err());
}

#[test]
fn changed_rule_is_not_excused_as_a_nonpayload() {
    let text = draft_text().replacen("\"maxLength\": 64", "\"maxLength\": 65", 1);
    assert!(check_draft(&text).is_err());
}

#[test]
fn changed_meaning_and_global_annotation_fail() {
    let text = draft_text().replacen(
        "Meaning: Model designation",
        "Meaning: Altered designation",
        1,
    );
    assert!(check_draft(&text).is_err());
    let text = draft_text().replacen(
        "All numeric values are integers",
        "All numeric values are floats",
        1,
    );
    assert!(check_draft(&text).is_err());
}

#[test]
fn identical_duplicate_json_key_is_still_rejected() {
    let text = draft_text().replacen(
        "\"maxLength\": 64,",
        "\"maxLength\": 64,\n    \"maxLength\": 64,",
        1,
    );
    assert!(check_draft(&text).is_err());
}

#[test]
fn changed_explanatory_block_cannot_borrow_its_marker() {
    let text = draft_text().replacen("L_i = SHA-256", "L_i = SHA-512", 1);
    assert!(check_draft(&text).is_err());
}

#[test]
fn mislabelled_json_is_rejected() {
    let text = draft_text().replacen("~~~ json", "~~~ text", 1);
    assert!(check_draft(&text).is_err());
}

#[test]
fn vocabulary_artwork_reserves_the_renderers_three_column_margin() {
    for block in fenced_blocks(&draft_text()).unwrap() {
        if block.id.starts_with("vocabulary-") {
            assert!(
                block
                    .body
                    .lines()
                    .all(|line| line.chars().count() <= VOCABULARY_SOURCE_COLUMNS)
            );
            serde_json::from_str::<Value>(&block.body).unwrap();
        }
    }
}

#[test]
fn long_pattern_keeps_its_exact_string_and_separates_only_the_comma() {
    let pattern = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$";
    let value = serde_json::json!({"pattern": pattern, "type": "string"});
    let display = display_json(&value);
    let reconstructed: Value = serde_json::from_str(&display).unwrap();
    assert_eq!(reconstructed, value);
    assert!(
        display
            .lines()
            .all(|line| line.chars().count() <= VOCABULARY_SOURCE_COLUMNS)
    );
    let token = serde_json::to_string(pattern).unwrap();
    assert!(display.contains(&format!("{token}\n,")));
}

/// The displayed payload figure of `draft`, as written between its fences.
fn payload_display(draft: &str) -> String {
    fenced_blocks(draft)
        .unwrap()
        .into_iter()
        .find(|block| block.id == "payload-example")
        .unwrap()
        .body
}

/// Replaces the payload figure's display and proves the text changed.
fn with_payload_display(draft: &str, display: &str) -> String {
    let original = payload_display(draft);
    assert_eq!(draft.matches(&original).count(), 1);
    assert_ne!(original, display, "the mutation did not apply");
    draft.replacen(&original, display, 1)
}

fn refusal(draft: &str) -> String {
    check_draft(draft).expect_err("the altered document must be refused")
}

#[test]
fn no_display_line_in_any_block_is_overlong() {
    let blocks = fenced_blocks(&draft_text()).unwrap();
    assert_eq!(blocks.len(), EXPECTED_BLOCK_COUNT);
    for block in blocks {
        for line in block.body.lines() {
            assert!(
                line.chars().count() <= DISPLAY_COLUMNS,
                "{}: {line}",
                block.id
            );
        }
    }
}

#[test]
fn an_overlong_display_line_is_refused_at_the_content_layer() {
    // Unfolding the figure by hand restores the old long lines. The logical
    // JSON is unchanged, so only the display rule can refuse it.
    let draft = draft_text();
    let display = payload_display(&draft);
    let unfolded = draft_source::unfold_rfc8792(&display).unwrap();
    let relaid = format!("{}\n\n{unfolded}", draft_source::FOLD_HEADER);
    assert!(refusal(&with_payload_display(&draft, &relaid)).contains("display: line"));
}

#[test]
fn the_payload_figure_unfolds_to_the_emitted_example_exactly() {
    let display = payload_display(&draft_text());
    let unfolded = draft_source::unfold_rfc8792(&display).unwrap();
    assert_eq!(unfolded, pask_wire::canonical_example_07().unwrap());
    let terminated = format!("{unfolded}\n");
    assert_eq!(terminated.len(), draft_source::UNFOLDED_FIGURE_BYTES);
    assert_eq!(
        pask_wire::sha256_prefixed(terminated.as_bytes()),
        draft_source::UNFOLDED_FIGURE_HASH
    );
    // Round trip: the logical lines survive a fold made the way the figure
    // makes them, and the figure's own display is reproduced exactly.
    let refolded: Vec<String> = unfolded
        .lines()
        .flat_map(|line| {
            if line.chars().count() <= DISPLAY_COLUMNS {
                return vec![line.to_string()];
            }
            let indent = line.len() - line.trim_start_matches(' ').len();
            let (head, tail) = line.split_at(65);
            vec![
                format!("{head}\\"),
                format!("{}{tail}", " ".repeat(indent + 2)),
            ]
        })
        .collect();
    let redisplayed = format!("{}\n\n{}", draft_source::FOLD_HEADER, refolded.join("\n"));
    assert_eq!(redisplayed, display);
    assert_eq!(
        draft_source::unfold_rfc8792(&redisplayed).unwrap(),
        unfolded
    );
}

#[test]
fn a_missing_or_unsupported_fold_header_fails() {
    let draft = draft_text();
    let display = payload_display(&draft);
    let header = format!("{}\n\n", draft_source::FOLD_HEADER);
    let without = display.strip_prefix(&header).unwrap();
    assert!(refusal(&with_payload_display(&draft, without)).contains("fold header: missing"));
    let no_blank = display.replacen(&header, &format!("{}\n", draft_source::FOLD_HEADER), 1);
    assert!(
        refusal(&with_payload_display(&draft, &no_blank))
            .contains("fold header: not followed by one blank line")
    );
    for other in [
        display.replacen("NOTE: '\\'", "NOTE: '\\\\'", 1),
        display.replacen("RFC 8792", "RFC 7994", 1),
        display.replacen("line wrapping", "line folding", 1),
    ] {
        assert!(
            refusal(&with_payload_display(&draft, &other))
                .contains("fold header: unsupported header")
        );
    }
}

#[test]
fn a_dangling_or_malformed_continuation_fails() {
    let draft = draft_text();
    let display = payload_display(&draft);
    // The last displayed line gains a marker with nothing after it.
    let dangling = format!("{display}\\");
    assert!(
        refusal(&with_payload_display(&draft, &dangling))
            .contains("continuation: dangling fold marker")
    );
    // The first continuation loses its text.
    let tail = "      444444444444444444444444\",";
    assert_eq!(display.matches(tail).count(), 1);
    let emptied = display.replacen(tail, "      ", 1);
    assert!(
        refusal(&with_payload_display(&draft, &emptied))
            .contains("continuation: nothing follows the fold")
    );
    let tabbed = display.replacen(tail, "\t444444444444444444444444\",", 1);
    assert!(
        refusal(&with_payload_display(&draft, &tabbed))
            .contains("continuation: indentation other than spaces")
    );
}

#[test]
fn unexpected_wrapping_fails_even_when_the_json_is_unchanged() {
    let draft = draft_text();
    let display = payload_display(&draft);
    let relaid = display.replacen("    \"seq\": 0", "    \"seq\": \\\n      0", 1);
    assert_ne!(relaid, display);
    // The logical JSON is the same, so only the wrapping rule refuses it.
    assert!(refusal(&with_payload_display(&draft, &relaid)).contains("unexpected wrapping"));
}

#[test]
fn changed_unfolded_content_fails_the_exact_comparison() {
    let draft = draft_text();
    let display = payload_display(&draft);
    for (from, to) in [
        ("\"seq\": 0", "\"seq\": 1"),
        // In a continuation line: visible only after unfolding.
        ("978d2fede70bde4a1bb", "978d2fede70bde4a1bc"),
        // Before the marker: the unfolded string is one digit different.
        (
            "sha256:d9818729036b31e66078dade02bc83dc69cb5935ac226\\",
            "sha256:d9818729036b31e66078dade02bc83dc69cb5935ac227\\",
        ),
        ("\"prevHash\": null", "\"prevHash\":  null"),
        (
            "\"spec\": \"wilder.pser/0.7\"",
            "\"spec\": \"wilder.pser/0.6\"",
        ),
    ] {
        assert_eq!(display.matches(from).count(), 1, "{from}");
        let changed = display.replacen(from, to, 1);
        assert_eq!(
            refusal(&with_payload_display(&draft, &changed)),
            "block payload-example differs from its complete checked definition",
            "{from}"
        );
    }
}

#[test]
fn a_fold_header_on_another_block_is_a_difference_not_an_unfold() {
    let draft = draft_text();
    let fragment = r#"{"digest":"sha256:<64 lowercase hexadecimal digits>"}"#;
    assert_eq!(draft.matches(fragment).count(), 1);
    let folded = format!("{}\n\n{fragment}", draft_source::FOLD_HEADER);
    assert_eq!(
        refusal(&draft.replacen(fragment, &folded, 1)),
        "block content-evidence-digest-fragment differs from its complete checked definition"
    );
}

#[test]
fn every_inherited_mutation_still_changes_the_active_document() {
    // A mutation that no longer matches the text would make its negative
    // test pass for the wrong reason. Each one is shown to apply here.
    let draft = draft_text();
    for needle in [
        "{: #content-evidence-pointer-fragment}",
        "~~~ json",
        "\"maxLength\": 64",
        "Meaning: Model designation",
        "All numeric values are integers",
        "\"maxLength\": 64,",
        "L_i = SHA-256",
    ] {
        assert!(draft.contains(needle), "{needle}");
    }
}
