// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Wilder Management Inc. (d/b/a Wilder Robotics)
// pask-wire-cli is licensed Apache-2.0. See LICENSING.md.

//! Test-only reader of `docs/current-draft.json`, the sole selection of the
//! active profile document, and of the one line-folded figure that document
//! carries. Both repository document tests include this file.
//!
//! The selection is verified before any document content is returned:
//! the manifest must be byte-identical to its canonical serialization, name
//! exactly the two declared sources, and record the size and SHA-256 that
//! each of them has on disk. There is no fallback to a file that happens to
//! be present and no newest-file rule. `scripts/check_current_draft.py` is
//! the same reader for the shell and Python checks.
//!
//! Because the two test binaries share this file, the negative tests below
//! run in each of them.

#![allow(dead_code)]

use serde_json::{Map, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub const MANIFEST: &str = "docs/current-draft.json";
pub const ACTIVE_PATH: &str = "docs/draft-wilder-scitt-physical-site-engage-receipt-07.md";
pub const HISTORICAL_PATH: &str = "docs/draft-wilder-scitt-physical-site-engage-receipt-05.md";
pub const POSTED_REVISION: &str = "07";
pub const POSTED_URL: &str =
    "https://www.ietf.org/archive/id/draft-wilder-scitt-physical-site-engage-receipt-07.txt";

/// The exact first line of the one folded figure. RFC 8792, single backslash.
pub const FOLD_HEADER: &str = r"NOTE: '\' line wrapping per RFC 8792";

/// xml2rfc's pinned text renderer indents artwork by three columns. A source
/// line of 69 columns is the widest that renders inside 72.
pub const DISPLAY_COLUMNS: usize = 69;

/// Size and SHA-256 of the unfolded payload figure, with each of its lines
/// LF-terminated. The same text without its final LF is what
/// `pask_wire::canonical_example_07()` returns.
pub const UNFOLDED_FIGURE_BYTES: usize = 2278;
pub const UNFOLDED_FIGURE_HASH: &str =
    "sha256:2ebe6db749675d62c92d0881c8b7e27184e86439ee2b69bd507382d009faabe2";

#[derive(Debug)]
pub struct ActiveDraft {
    pub path: PathBuf,
    pub text: String,
}

struct Source {
    bytes: u64,
    path: String,
    sha256: String,
}

pub fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The verified active document of this checkout.
pub fn active_draft_text() -> String {
    match load(&workspace_root()) {
        Ok(draft) => draft.text,
        Err(error) => panic!("active-draft selection refused: {error}"),
    }
}

fn closed<'a>(
    value: &'a Value,
    keys: &[&str],
    place: &str,
) -> Result<&'a Map<String, Value>, String> {
    let object = value
        .as_object()
        .ok_or_else(|| format!("{place}: expected an object"))?;
    let mut found: Vec<&str> = object.keys().map(String::as_str).collect();
    found.sort_unstable();
    if found != keys {
        return Err(format!(
            "{place}: members must be exactly {}; found {}",
            keys.join(", "),
            found.join(", ")
        ));
    }
    Ok(object)
}

fn count(value: &Value, place: &str) -> Result<u64, String> {
    // `as_u64` is `None` for a Boolean, a string, a negative number and any
    // number written with a fraction or an exponent.
    value
        .as_u64()
        .ok_or_else(|| format!("{place}: expected a non-negative JSON integer"))
}

fn hash(value: &Value, place: &str) -> Result<String, String> {
    value
        .as_str()
        .filter(|text| {
            text.len() == 64
                && text
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        })
        .map(str::to_string)
        .ok_or_else(|| format!("{place}: expected 64 lowercase hexadecimal digits"))
}

fn exact_path(value: &Value, expected: &str, place: &str) -> Result<String, String> {
    let text = value
        .as_str()
        .ok_or_else(|| format!("{place}: expected a string"))?;
    let drive = text.len() >= 2 && text.as_bytes()[0].is_ascii_alphabetic() && &text[1..2] == ":";
    if text.starts_with('/') || text.starts_with('\\') || drive {
        return Err(format!("{place}: absolute path refused: {text}"));
    }
    if text.contains('\\')
        || text
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(format!(
            "{place}: traversing or unnormalized path refused: {text}"
        ));
    }
    if text != expected {
        return Err(format!(
            "{place}: expected exactly {expected}, found {text}"
        ));
    }
    Ok(text.to_string())
}

fn source(value: &Value, expected: &str, place: &str) -> Result<Source, String> {
    let object = closed(value, &["bytes", "path", "sha256"], place)?;
    Ok(Source {
        bytes: count(&object["bytes"], &format!("{place}.bytes"))?,
        path: exact_path(&object["path"], expected, &format!("{place}.path"))?,
        sha256: hash(&object["sha256"], &format!("{place}.sha256"))?,
    })
}

fn source_json(source: &Source) -> String {
    format!(
        r#"{{"bytes":{},"path":"{}","sha256":"{}"}}"#,
        source.bytes, source.path, source.sha256
    )
}

/// Validates manifest bytes and returns the active and historical sources.
///
/// The canonical form is rebuilt from the validated fields and compared with
/// the stored bytes. `serde_json` keeps the last of two members with the same
/// name, so without that comparison a duplicate would disappear in parsing.
fn parse_manifest(raw: &[u8]) -> Result<(Source, Source), String> {
    if !raw.is_ascii() {
        return Err("manifest: not ASCII".into());
    }
    let text = std::str::from_utf8(raw).map_err(|_| "manifest: not ASCII".to_string())?;
    if !text.ends_with('\n') || text.ends_with("\n\n") {
        return Err("manifest: must end in exactly one LF".into());
    }
    let value: Value =
        serde_json::from_str(text).map_err(|error| format!("manifest: not valid JSON: {error}"))?;
    let top = closed(&value, &["active", "historical", "posted"], "manifest")?;
    let active = source(&top["active"], ACTIVE_PATH, "active")?;
    let historical = match top["historical"].as_array().map(Vec::as_slice) {
        Some([only]) => source(only, HISTORICAL_PATH, "historical[0]")?,
        _ => return Err("historical: expected an array of exactly one source".into()),
    };
    let posted = closed(
        &top["posted"],
        &["bytes", "revision", "sha256", "url"],
        "posted",
    )?;
    if posted["revision"].as_str() != Some(POSTED_REVISION) {
        return Err(format!(
            "posted.revision: expected exactly \"{POSTED_REVISION}\""
        ));
    }
    if !ACTIVE_PATH.ends_with(&format!("-{POSTED_REVISION}.md")) {
        return Err("posted.revision: does not name the active source revision".into());
    }
    if posted["url"].as_str() != Some(POSTED_URL) {
        return Err(format!("posted.url: expected exactly {POSTED_URL}"));
    }
    let posted_bytes = count(&posted["bytes"], "posted.bytes")?;
    let posted_hash = hash(&posted["sha256"], "posted.sha256")?;
    let canonical = format!(
        r#"{{"active":{},"historical":[{}],"posted":{{"bytes":{},"revision":"{}","sha256":"{}","url":"{}"}}}}"#,
        source_json(&active),
        source_json(&historical),
        posted_bytes,
        POSTED_REVISION,
        posted_hash,
        POSTED_URL
    ) + "\n";
    if canonical != text {
        return Err(
            "manifest: not in canonical form (sorted members, no insignificant \
             whitespace, one trailing LF)"
                .into(),
        );
    }
    Ok((active, historical))
}

fn regular_file(root: &Path, relative: &str, place: &str) -> Result<Vec<u8>, String> {
    let full = root.join(relative);
    let info = fs::symlink_metadata(&full).map_err(|_| format!("{place}: {relative} is absent"))?;
    if info.file_type().is_symlink() {
        return Err(format!("{place}: {relative} is a symbolic link"));
    }
    if !info.file_type().is_file() {
        return Err(format!("{place}: {relative} is not a regular file"));
    }
    fs::read(&full).map_err(|error| format!("{place}: {relative} is unreadable: {error}"))
}

fn verified(root: &Path, source: &Source, place: &str) -> Result<Vec<u8>, String> {
    let data = regular_file(root, &source.path, place)?;
    if data.len() as u64 != source.bytes {
        return Err(format!(
            "{place}: {} is {} bytes, manifest declares {}",
            source.path,
            data.len(),
            source.bytes
        ));
    }
    let digest = pask_wire::sha256_prefixed(&data);
    if digest != format!("sha256:{}", source.sha256) {
        return Err(format!(
            "{place}: {} has SHA-256 {}, manifest declares {}",
            source.path,
            digest.trim_start_matches("sha256:"),
            source.sha256
        ));
    }
    Ok(data)
}

fn file_name(relative: &str) -> String {
    relative.rsplit('/').next().unwrap_or(relative).to_string()
}

/// Returns the active document of the tree at `root`, or the first refusal.
pub fn load(root: &Path) -> Result<ActiveDraft, String> {
    let docs = root.join("docs");
    let info = fs::symlink_metadata(&docs).map_err(|_| "docs: directory is absent".to_string())?;
    if info.file_type().is_symlink() || !info.file_type().is_dir() {
        return Err("docs: not a real directory".into());
    }
    let (active, historical) = parse_manifest(&regular_file(root, MANIFEST, "manifest")?)?;
    let mut declared = vec![file_name(ACTIVE_PATH), file_name(HISTORICAL_PATH)];
    declared.sort();
    let mut present = Vec::new();
    for entry in fs::read_dir(&docs).map_err(|error| format!("docs: unreadable: {error}"))? {
        let entry = entry.map_err(|error| format!("docs: unreadable: {error}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("draft-") {
            present.push(name);
        }
    }
    present.sort();
    if present != declared {
        let undeclared: Vec<_> = present.iter().filter(|n| !declared.contains(n)).collect();
        let absent: Vec<_> = declared.iter().filter(|n| !present.contains(n)).collect();
        return Err(format!(
            "inventory: docs/ must hold exactly the declared sources; \
             undeclared: {undeclared:?}; absent: {absent:?}"
        ));
    }
    let data = verified(root, &active, "active")?;
    verified(root, &historical, "historical[0]")?;
    let text = String::from_utf8(data).map_err(|_| "active: source is not UTF-8".to_string())?;
    Ok(ActiveDraft {
        path: root.join(&active.path),
        text,
    })
}

/// Unfolds the one figure that carries the RFC 8792 single-backslash header.
///
/// The body must start with exactly [`FOLD_HEADER`] and one blank line. For
/// each line that ends in a backslash, that backslash, the line ending and
/// the leading spaces of the next line are removed, which is all the
/// convention removes. Nothing else is trimmed, joined or normalized.
///
/// Refused: a missing or different header, a header with no blank line after
/// it, a fold marker on the last line, a marker with nothing before it, a
/// continuation that is empty or starts with a tab once its leading spaces
/// are gone, a displayed line wider than [`DISPLAY_COLUMNS`], and a fold on
/// a logical line that already fits in that width.
pub fn unfold_rfc8792(body: &str) -> Result<String, String> {
    let lines: Vec<&str> = body.split('\n').collect();
    match lines.first() {
        Some(first) if *first == FOLD_HEADER => {}
        Some(first) if first.starts_with("NOTE: ") => {
            return Err(format!("fold header: unsupported header {first:?}"));
        }
        _ => return Err("fold header: missing RFC 8792 header".into()),
    }
    if lines.get(1) != Some(&"") {
        return Err("fold header: not followed by one blank line".into());
    }
    let lines = &lines[2..];
    let mut output = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        let mut logical = String::new();
        let mut current = lines[index];
        let mut folded = false;
        loop {
            if current.chars().count() > DISPLAY_COLUMNS {
                return Err(format!(
                    "display: line {} is wider than {DISPLAY_COLUMNS} columns",
                    index + 3
                ));
            }
            let Some(head) = current.strip_suffix('\\') else {
                logical.push_str(current);
                break;
            };
            if head.trim_matches(' ').is_empty() {
                return Err(format!(
                    "continuation: fold marker with nothing before it at line {}",
                    index + 3
                ));
            }
            let Some(next) = lines.get(index + 1) else {
                return Err(format!(
                    "continuation: dangling fold marker at line {}",
                    index + 3
                ));
            };
            let rest = next.trim_start_matches(' ');
            if rest.is_empty() {
                return Err(format!(
                    "continuation: nothing follows the fold at line {}",
                    index + 3
                ));
            }
            if rest.starts_with(char::is_whitespace) {
                return Err(format!(
                    "continuation: indentation other than spaces at line {}",
                    index + 4
                ));
            }
            logical.push_str(head);
            folded = true;
            index += 1;
            current = rest;
            // The width of a continuation is measured on the displayed line.
            if next.chars().count() > DISPLAY_COLUMNS {
                return Err(format!(
                    "display: line {} is wider than {DISPLAY_COLUMNS} columns",
                    index + 3
                ));
            }
        }
        if folded && logical.chars().count() <= DISPLAY_COLUMNS {
            return Err(format!(
                "unexpected wrapping: the line ending at {} fits without a fold",
                index + 3
            ));
        }
        output.push(logical);
        index += 1;
    }
    Ok(output.join("\n"))
}

#[cfg(test)]
mod selection_tests {
    use super::*;

    const ACTIVE_BODY: &[u8] = b"synthetic active source\n";
    const HISTORICAL_BODY: &[u8] = b"synthetic historical source\n";
    const POSTED_HASH: &str = "f6b1bf64810c530832ebfa0fa490e452c4d6009c7b801084871aa70c0f592825";

    fn hex(data: &[u8]) -> String {
        pask_wire::sha256_prefixed(data)
            .trim_start_matches("sha256:")
            .to_string()
    }

    fn manifest_text() -> String {
        format!(
            r#"{{"active":{{"bytes":{},"path":"{ACTIVE_PATH}","sha256":"{}"}},"historical":[{{"bytes":{},"path":"{HISTORICAL_PATH}","sha256":"{}"}}],"posted":{{"bytes":292624,"revision":"07","sha256":"{POSTED_HASH}","url":"{POSTED_URL}"}}}}"#,
            ACTIVE_BODY.len(),
            hex(ACTIVE_BODY),
            HISTORICAL_BODY.len(),
            hex(HISTORICAL_BODY)
        ) + "\n"
    }

    /// A small tree the reader accepts, removed again when dropped.
    struct Tree(PathBuf);

    impl Tree {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "pask-draft-source-{}-{}-{name}",
                std::process::id(),
                env!("CARGO_CRATE_NAME")
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("docs")).unwrap();
            fs::write(root.join(ACTIVE_PATH), ACTIVE_BODY).unwrap();
            fs::write(root.join(HISTORICAL_PATH), HISTORICAL_BODY).unwrap();
            fs::write(root.join(MANIFEST), manifest_text()).unwrap();
            Tree(root)
        }

        fn manifest(&self, text: &str) -> &Self {
            fs::write(self.0.join(MANIFEST), text).unwrap();
            self
        }

        fn refusal(&self) -> String {
            load(&self.0).expect_err("the selection must be refused")
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Asserts one refusal, and that it is the refusal the case is about.
    fn refused(tree: &Tree, fragment: &str) {
        let error = tree.refusal();
        assert!(
            error.contains(fragment),
            "refused for the wrong reason: {error} (wanted: {fragment})"
        );
    }

    /// Replaces one occurrence and proves the manifest really changed.
    fn altered(from: &str, to: &str) -> String {
        let text = manifest_text();
        let changed = text.replacen(from, to, 1);
        assert_ne!(changed, text, "the mutation {from:?} did not apply");
        changed
    }

    #[test]
    fn the_committed_selection_is_accepted_and_names_the_active_source() {
        let draft = load(&workspace_root()).unwrap();
        assert!(draft.path.ends_with(ACTIVE_PATH));
        assert!(draft.text.contains(&format!(
            "docname: {}",
            file_name(ACTIVE_PATH).trim_end_matches(".md")
        )));
    }

    #[test]
    fn a_synthetic_tree_with_a_matching_manifest_is_accepted() {
        let tree = Tree::new("accepted");
        assert_eq!(load(&tree.0).unwrap().text.as_bytes(), ACTIVE_BODY);
    }

    #[test]
    fn an_absent_manifest_is_refused_with_no_fallback() {
        let tree = Tree::new("absent");
        fs::remove_file(tree.0.join(MANIFEST)).unwrap();
        refused(&tree, "manifest: docs/current-draft.json is absent");
    }

    #[test]
    fn a_malformed_manifest_is_refused() {
        let tree = Tree::new("malformed");
        refused(tree.manifest(""), "must end in exactly one LF");
        refused(tree.manifest("not json\n"), "not valid JSON");
        refused(tree.manifest("{}\n"), "manifest: members must be exactly");
        refused(
            tree.manifest(&format!("[{}]\n", manifest_text().trim_end())),
            "manifest: expected an object",
        );
        refused(
            tree.manifest(manifest_text().trim_end()),
            "must end in exactly one LF",
        );
        refused(
            tree.manifest(&(manifest_text() + "\n")),
            "must end in exactly one LF",
        );
        refused(
            tree.manifest(&altered("\"07\"", "\"0\u{e9}7\"")),
            "not ASCII",
        );
    }

    #[test]
    fn a_noncanonical_manifest_is_refused() {
        let tree = Tree::new("noncanonical");
        let canonical = "not in canonical form";
        refused(tree.manifest(&altered("\":", "\": ")), canonical);
        refused(
            tree.manifest(&altered(
                "\"revision\":\"07\"",
                r#""revision":"\u0030\u0037""#,
            )),
            canonical,
        );
        refused(
            tree.manifest(&altered("\"active\"", r#""\u0061ctive""#)),
            canonical,
        );
        let value: Value = serde_json::from_str(&manifest_text()).unwrap();
        let reordered = format!(
            "{{\"posted\":{},\"active\":{},\"historical\":{}}}\n",
            value["posted"], value["active"], value["historical"]
        );
        refused(tree.manifest(&reordered), canonical);
        let pretty = serde_json::to_string_pretty(&value).unwrap() + "\n";
        refused(tree.manifest(&pretty), canonical);
    }

    #[test]
    fn a_duplicate_member_cannot_disappear_in_parsing() {
        let tree = Tree::new("duplicate");
        // serde_json keeps the last member. Each of these parses to the same
        // value as the good manifest and is refused only for its bytes.
        refused(
            tree.manifest(&altered(
                "\"revision\":\"07\"",
                "\"revision\":\"07\",\"revision\":\"07\"",
            )),
            "not in canonical form",
        );
        refused(
            tree.manifest(&altered(
                "\"revision\":\"07\"",
                "\"revision\":\"06\",\"revision\":\"07\"",
            )),
            "not in canonical form",
        );
        let first = format!(
            "{{\"active\":{{}},{}",
            manifest_text().trim_start_matches('{')
        );
        refused(tree.manifest(&first), "not in canonical form");
    }

    #[test]
    fn unknown_and_missing_members_are_refused() {
        let tree = Tree::new("members");
        refused(
            tree.manifest(&altered("{\"active\"", "{\"fallback\":1,\"active\"")),
            "manifest: members must be exactly",
        );
        refused(
            tree.manifest(&altered(
                &format!(",\"sha256\":\"{}\"}},\"historical\"", hex(ACTIVE_BODY)),
                "},\"historical\"",
            )),
            "active: members must be exactly",
        );
        refused(
            tree.manifest(&altered("{\"bytes\":24,", "{\"bytes\":24,\"note\":\"x\",")),
            "active: members must be exactly",
        );
        refused(
            tree.manifest(&altered(
                "\"revision\":\"07\",",
                "\"path\":\"x\",\"revision\":\"07\",",
            )),
            "posted: members must be exactly",
        );
        refused(
            tree.manifest(&altered("\"revision\":\"07\",", "")),
            "posted: members must be exactly",
        );
        refused(
            tree.manifest(&altered("\"historical\":[{", "\"historical\":[{\"a\":1,")),
            "historical[0]: members must be exactly",
        );
        refused(
            tree.manifest(&altered("\"historical\":[", "\"historical\":[[],")),
            "historical: expected an array of exactly one source",
        );
    }

    #[test]
    fn wrong_types_are_refused() {
        let tree = Tree::new("types");
        let integer = "active.bytes: expected a non-negative JSON integer";
        for value in ["true", "false", "\"24\"", "-1", "24.0", "24e0", "null"] {
            refused(
                tree.manifest(&altered("\"bytes\":24,", &format!("\"bytes\":{value},"))),
                integer,
            );
        }
        refused(
            tree.manifest(&altered("\"bytes\":292624", "\"bytes\":true")),
            "posted.bytes: expected a non-negative JSON integer",
        );
        refused(
            tree.manifest(&altered("\"bytes\":28,", "\"bytes\":\"28\",")),
            "historical[0].bytes: expected a non-negative JSON integer",
        );
        let active_hash = hex(ACTIVE_BODY);
        for value in [
            format!("\"{}\"", active_hash.to_uppercase()),
            format!("\"{}\"", &active_hash[1..]),
            format!("\"sha256:{active_hash}\""),
            "0".to_string(),
        ] {
            refused(
                tree.manifest(&altered(&format!("\"{active_hash}\""), &value)),
                "active.sha256: expected 64 lowercase hexadecimal digits",
            );
        }
        refused(
            tree.manifest(&altered(
                &format!("\"{POSTED_HASH}\""),
                &format!("\"{}\"", POSTED_HASH.to_uppercase()),
            )),
            "posted.sha256: expected 64 lowercase hexadecimal digits",
        );
        refused(
            tree.manifest(&altered(
                &format!("\"path\":\"{ACTIVE_PATH}\""),
                "\"path\":7",
            )),
            "active.path: expected a string",
        );
    }

    #[test]
    fn a_wrong_revision_or_url_is_refused() {
        let tree = Tree::new("posted");
        for value in ["\"06\"", "\"7\"", "7"] {
            refused(
                tree.manifest(&altered(
                    "\"revision\":\"07\"",
                    &format!("\"revision\":{value}"),
                )),
                "posted.revision: expected exactly \"07\"",
            );
        }
        refused(
            tree.manifest(&altered("-07.txt", "-06.txt")),
            "posted.url: expected exactly",
        );
        refused(
            tree.manifest(&altered("https://", "http://")),
            "posted.url: expected exactly",
        );
    }

    #[test]
    fn absolute_traversing_and_other_paths_are_refused() {
        let tree = Tree::new("paths");
        let active = format!("\"path\":\"{ACTIVE_PATH}\"");
        let cases = [
            (
                format!("/{ACTIVE_PATH}"),
                "active.path: absolute path refused",
            ),
            (
                "C:/docs/draft.md".to_string(),
                "active.path: absolute path refused",
            ),
            (
                format!("docs/../{ACTIVE_PATH}"),
                "active.path: traversing or unnormalized path refused",
            ),
            (
                format!("./{ACTIVE_PATH}"),
                "active.path: traversing or unnormalized path refused",
            ),
            (
                ACTIVE_PATH.replace('/', "//"),
                "active.path: traversing or unnormalized path refused",
            ),
            (HISTORICAL_PATH.to_string(), "active.path: expected exactly"),
            (
                ACTIVE_PATH.replace("-07.md", "-08.md"),
                "active.path: expected exactly",
            ),
        ];
        for (path, fragment) in cases {
            refused(
                tree.manifest(&altered(&active, &format!("\"path\":\"{path}\""))),
                fragment,
            );
        }
        refused(
            tree.manifest(&altered(
                &format!("\"path\":\"{HISTORICAL_PATH}\""),
                &format!("\"path\":\"{ACTIVE_PATH}\""),
            )),
            "historical[0].path: expected exactly",
        );
    }

    #[test]
    fn a_wrong_declared_size_or_hash_is_refused() {
        let tree = Tree::new("declared");
        refused(
            tree.manifest(&altered("\"bytes\":24,", "\"bytes\":25,")),
            "is 24 bytes, manifest declares 25",
        );
        refused(
            tree.manifest(&altered(&hex(ACTIVE_BODY), &"0".repeat(64))),
            "active: docs/draft-wilder-scitt-physical-site-engage-receipt-07.md has SHA-256",
        );
        refused(
            tree.manifest(&altered(&hex(HISTORICAL_BODY), &"f".repeat(64))),
            "historical[0]: docs/draft-wilder-scitt-physical-site-engage-receipt-05.md has SHA-256",
        );
    }

    #[test]
    fn the_outer_hash_gate_refuses_a_changed_active_source() {
        let tree = Tree::new("outer-hash");
        // Same size, one byte different: only the hash can see it.
        fs::write(tree.0.join(ACTIVE_PATH), b"Synthetic active source\n").unwrap();
        refused(
            &tree,
            "active: docs/draft-wilder-scitt-physical-site-engage-receipt-07.md has SHA-256",
        );
        fs::write(tree.0.join(ACTIVE_PATH), b"synthetic active source\n\n").unwrap();
        refused(&tree, "is 25 bytes, manifest declares 24");
    }

    #[test]
    fn a_changed_historical_source_is_refused() {
        let tree = Tree::new("historical");
        fs::write(
            tree.0.join(HISTORICAL_PATH),
            b"Synthetic historical source\n",
        )
        .unwrap();
        refused(
            &tree,
            "historical[0]: docs/draft-wilder-scitt-physical-site-engage-receipt-05.md has SHA-256",
        );
        fs::write(tree.0.join(HISTORICAL_PATH), b"shorter\n").unwrap();
        refused(&tree, "is 8 bytes, manifest declares 28");
    }

    #[test]
    fn an_absent_source_is_refused() {
        let tree = Tree::new("absent-active");
        fs::remove_file(tree.0.join(ACTIVE_PATH)).unwrap();
        refused(&tree, "inventory: docs/ must hold exactly");
        let tree = Tree::new("absent-historical");
        fs::remove_file(tree.0.join(HISTORICAL_PATH)).unwrap();
        refused(&tree, "inventory: docs/ must hold exactly");
    }

    #[test]
    fn an_undeclared_draft_is_refused_and_never_selected() {
        for (name, extra) in [
            ("later", ACTIVE_PATH.replace("-07.md", "-08.md")),
            ("earlier", ACTIVE_PATH.replace("-07.md", "-06.md")),
            ("other", "docs/draft-example-00.md".to_string()),
            ("rendering", ACTIVE_PATH.replace(".md", ".xml")),
        ] {
            let tree = Tree::new(&format!("undeclared-{name}"));
            fs::write(tree.0.join(&extra), b"undeclared\n").unwrap();
            refused(&tree, "undeclared: [\"");
        }
        // No manifest and a newer file present: still no selection.
        let tree = Tree::new("newest");
        fs::write(
            tree.0.join(ACTIVE_PATH.replace("-07.md", "-08.md")),
            b"newest\n",
        )
        .unwrap();
        fs::remove_file(tree.0.join(MANIFEST)).unwrap();
        refused(&tree, "manifest: docs/current-draft.json is absent");
    }

    #[cfg(unix)]
    #[test]
    fn symbolic_links_are_refused() {
        use std::os::unix::fs::symlink;
        for (name, relative, fragment) in [
            (
                "active",
                ACTIVE_PATH,
                "active: docs/draft-wilder-scitt-physical-site-engage-receipt-07.md is a symbolic link",
            ),
            (
                "historical",
                HISTORICAL_PATH,
                "historical[0]: docs/draft-wilder-scitt-physical-site-engage-receipt-05.md is a symbolic link",
            ),
            (
                "manifest",
                MANIFEST,
                "manifest: docs/current-draft.json is a symbolic link",
            ),
        ] {
            let tree = Tree::new(&format!("link-{name}"));
            let outside = tree.0.join("copy");
            fs::rename(tree.0.join(relative), &outside).unwrap();
            symlink(&outside, tree.0.join(relative)).unwrap();
            refused(&tree, fragment);
        }
        let tree = Tree::new("link-docs");
        fs::rename(tree.0.join("docs"), tree.0.join("real-docs")).unwrap();
        symlink(tree.0.join("real-docs"), tree.0.join("docs")).unwrap();
        refused(&tree, "docs: not a real directory");
    }
}

#[cfg(test)]
mod fold_tests {
    use super::*;

    fn folded(lines: &[&str]) -> String {
        let mut body = vec![FOLD_HEADER, ""];
        body.extend_from_slice(lines);
        body.join("\n")
    }

    const LONG_A: &str = "    \"digest\": \"sha256:0000000000000000000000000000000000000000\\";
    const LONG_B: &str = "      000000000000000000000000\",";

    #[test]
    fn a_folded_line_unfolds_to_the_exact_logical_line() {
        let body = folded(&["{", LONG_A, LONG_B, "    \"n\": 1", "}"]);
        assert_eq!(
            unfold_rfc8792(&body).unwrap(),
            format!(
                "{{\n    \"digest\": \"sha256:{}\",\n    \"n\": 1\n}}",
                "0".repeat(64)
            )
        );
    }

    #[test]
    fn only_the_marker_newline_and_leading_spaces_are_removed() {
        // Trailing and interior spaces of the logical line survive.
        let head = format!("  \"k\": \"{} \\", "a b".repeat(19));
        let body = folded(&[&head, "        tail  \""]);
        assert_eq!(
            unfold_rfc8792(&body).unwrap(),
            format!("  \"k\": \"{} tail  \"", "a b".repeat(19))
        );
        // An unfolded body passes through unchanged, blank lines included.
        let plain = folded(&["{", "", "  \"a\": 1", "}"]);
        assert_eq!(unfold_rfc8792(&plain).unwrap(), "{\n\n  \"a\": 1\n}");
    }

    #[test]
    fn a_line_may_fold_more_than_once() {
        let part = "0".repeat(60);
        let first = format!("\"{part}\\");
        let second = format!("  {part}\\");
        let third = format!("  {part}\"");
        let body = folded(&[&first, &second, &third]);
        assert_eq!(
            unfold_rfc8792(&body).unwrap(),
            format!("\"{}\"", "0".repeat(180))
        );
    }

    #[test]
    fn a_missing_or_unsupported_header_is_refused() {
        let missing = ["{", LONG_A, LONG_B, "}"].join("\n");
        assert!(
            unfold_rfc8792(&missing)
                .unwrap_err()
                .contains("fold header: missing RFC 8792 header")
        );
        assert!(
            unfold_rfc8792("")
                .unwrap_err()
                .contains("fold header: missing RFC 8792 header")
        );
        for header in [
            r"NOTE: '\\' line wrapping per RFC 8792",
            r"NOTE: '\' line wrapping per RFC 8792 ",
            r"NOTE: '\' line wrapping per RFC 7994",
            r"NOTE: '\' Line wrapping per RFC 8792",
        ] {
            let body = [header, "", "{", "}"].join("\n");
            assert!(
                unfold_rfc8792(&body)
                    .unwrap_err()
                    .contains("fold header: unsupported header"),
                "{header}"
            );
        }
        let no_blank = [FOLD_HEADER, "{", "}"].join("\n");
        assert!(
            unfold_rfc8792(&no_blank)
                .unwrap_err()
                .contains("fold header: not followed by one blank line")
        );
        let indented = format!(" {}", folded(&["{", "}"]));
        assert!(
            unfold_rfc8792(&indented)
                .unwrap_err()
                .contains("fold header: missing RFC 8792 header")
        );
    }

    #[test]
    fn a_dangling_or_malformed_continuation_is_refused() {
        let dangling = folded(&["{", LONG_A]);
        assert!(
            unfold_rfc8792(&dangling)
                .unwrap_err()
                .contains("continuation: dangling fold marker")
        );
        for empty in ["", "      "] {
            let body = folded(&["{", LONG_A, empty, "}"]);
            assert!(
                unfold_rfc8792(&body)
                    .unwrap_err()
                    .contains("continuation: nothing follows the fold"),
                "{empty:?}"
            );
        }
        let tab = folded(&["{", LONG_A, "\t000000000000000000000000\",", "}"]);
        assert!(
            unfold_rfc8792(&tab)
                .unwrap_err()
                .contains("continuation: indentation other than spaces")
        );
        let bare = folded(&["{", "    \\", LONG_B, "}"]);
        assert!(
            unfold_rfc8792(&bare)
                .unwrap_err()
                .contains("continuation: fold marker with nothing before it")
        );
    }

    #[test]
    fn unexpected_wrapping_and_overlong_display_lines_are_refused() {
        // A short line needs no fold; folding it is not this figure's layout.
        let needless = folded(&["{", "  \"a\": \\", "    1", "}"]);
        assert!(
            unfold_rfc8792(&needless)
                .unwrap_err()
                .contains("unexpected wrapping")
        );
        let wide = format!("  \"k\": \"{}\"", "0".repeat(64));
        assert!(wide.chars().count() > DISPLAY_COLUMNS);
        assert!(
            unfold_rfc8792(&folded(&["{", &wide, "}"]))
                .unwrap_err()
                .contains("display: line 4 is wider than 69 columns")
        );
        let wide_tail = format!("      {}\"", "0".repeat(64));
        assert!(
            unfold_rfc8792(&folded(&["{", LONG_A, &wide_tail, "}"]))
                .unwrap_err()
                .contains("display: line 5 is wider than 69 columns")
        );
    }
}
