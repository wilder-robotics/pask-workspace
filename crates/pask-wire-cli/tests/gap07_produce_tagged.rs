// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Wilder Management Inc. (d/b/a Wilder Robotics) <rob@wilder-robotics.com>
// pask-wire-cli is licensed Apache-2.0. See LICENSING.md.

//! GAP07-04 CLI: `produce-tagged` uses the `produce` input and key contract
//! and writes one tag-18 transmission form. `produce` stays untagged.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use ed25519_dalek::{SigningKey, pkcs8::DecodePrivateKey};
use pask_wire::{
    Payload, derive_candidate_entry, produce_ed25519, sha256_prefixed, verify_ed25519,
    wrap_cose_sign1_tag18,
};

/// Ed25519 example from RFC 8410 section 10.3. Public test material.
const RFC8410_PRIVATE_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC
-----END PRIVATE KEY-----
";

const RFC8410_PUBLIC_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=
-----END PUBLIC KEY-----
";

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pask-wire-cli"))
        .args(args)
        .output()
        .expect("the pask-wire CLI executes")
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pask-gap07-04-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos())
    ));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("private.pem"), RFC8410_PRIVATE_KEY_PEM).unwrap();
    fs::write(dir.join("public.pem"), RFC8410_PUBLIC_KEY_PEM).unwrap();
    dir
}

fn path(dir: &Path, file: &str) -> String {
    dir.join(file).to_str().expect("UTF-8 path").to_owned()
}

/// The error text a caller sees. A `RUST_BACKTRACE` trace names the command
/// function, so it is not part of the producer-rejection comparison.
fn reported_error(stderr: &[u8]) -> String {
    let text = String::from_utf8(stderr.to_vec()).expect("stderr is UTF-8");
    text.split_once("\nStack backtrace:")
        .map(|(head, _)| head.to_owned())
        .unwrap_or(text)
}

fn examples() -> Vec<(&'static str, String)> {
    vec![
        ("0.5", pask_wire::canonical_example().unwrap()),
        ("0.6", pask_wire::canonical_example_06().unwrap()),
        ("0.7", pask_wire::canonical_example_07().unwrap()),
    ]
}

#[test]
fn help_documents_untagged_output_and_the_tagged_command() {
    let produce = run(&["produce", "--help"]);
    assert!(produce.status.success());
    let produce_help = String::from_utf8(produce.stdout).unwrap();
    assert!(produce_help.contains("Usage: pask-wire-cli produce"));
    assert!(produce_help.contains("profile transmission"));
    assert!(produce_help.contains("produce-tagged"));

    let tagged = run(&["produce-tagged", "--help"]);
    assert!(tagged.status.success());
    let tagged_help = String::from_utf8(tagged.stdout).unwrap();
    assert!(tagged_help.contains("Usage: pask-wire-cli produce-tagged"));
    for flag in ["--input", "--private-key", "--output"] {
        assert!(tagged_help.contains(flag), "{tagged_help}");
    }
    assert!(tagged_help.contains("tag 18") || tagged_help.contains("tag-18"));
    assert!(tagged_help.contains("does not submit"));

    let missing = run(&["produce-tagged"]);
    assert_eq!(missing.status.code(), Some(2));
    let stderr = String::from_utf8(missing.stderr).unwrap();
    assert!(stderr.contains("produce-tagged"), "{stderr}");
    assert!(stderr.contains("--input"), "{stderr}");
}

#[test]
fn produce_stays_untagged_and_produce_tagged_prefixes_that_encoding() {
    let dir = scratch("profiles");
    let key = SigningKey::from_pkcs8_pem(RFC8410_PRIVATE_KEY_PEM).unwrap();
    let verifying = key.verifying_key();

    for (profile, example) in examples() {
        let input = dir.join(format!("input-{profile}.json"));
        let plain = dir.join(format!("plain-{profile}.cbor"));
        let tagged_path = dir.join(format!("tagged-{profile}.cbor"));
        fs::write(&input, example.as_bytes()).unwrap();

        let produced = run(&[
            "produce",
            "--input",
            input.to_str().unwrap(),
            "--private-key",
            &path(&dir, "private.pem"),
            "--output",
            plain.to_str().unwrap(),
        ]);
        assert!(
            produced.status.success(),
            "produce {profile} failed: {}",
            String::from_utf8_lossy(&produced.stderr)
        );
        let tagged_run = run(&[
            "produce-tagged",
            "--input",
            input.to_str().unwrap(),
            "--private-key",
            &path(&dir, "private.pem"),
            "--output",
            tagged_path.to_str().unwrap(),
        ]);
        assert!(
            tagged_run.status.success(),
            "produce-tagged {profile} failed: {}",
            String::from_utf8_lossy(&tagged_run.stderr)
        );

        let payload = Payload::from_json_for_production(example.as_bytes()).unwrap();
        let library = produce_ed25519(&payload, payload.witness_key(), &key).unwrap();
        let plain_bytes = fs::read(&plain).unwrap();
        let tagged_bytes = fs::read(&tagged_path).unwrap();
        assert_eq!(plain_bytes, library, "produce {profile} moved");
        assert_ne!(plain_bytes.first(), Some(&0xd2));
        assert_eq!(tagged_bytes, wrap_cose_sign1_tag18(&library).unwrap());
        assert_eq!(tagged_bytes.first(), Some(&0xd2));
        assert_eq!(&tagged_bytes[1..], library.as_slice());
        assert_ne!(
            sha256_prefixed(&plain_bytes),
            sha256_prefixed(&tagged_bytes)
        );
        assert_eq!(
            derive_candidate_entry(&plain_bytes).unwrap(),
            derive_candidate_entry(&tagged_bytes).unwrap()
        );
        assert_eq!(
            verify_ed25519(&tagged_bytes, &verifying).unwrap(),
            verify_ed25519(&plain_bytes, &verifying).unwrap()
        );

        let plain_verify = run(&[
            "verify",
            "--input",
            plain.to_str().unwrap(),
            "--public-key",
            &path(&dir, "public.pem"),
        ]);
        let tagged_verify = run(&[
            "verify",
            "--input",
            tagged_path.to_str().unwrap(),
            "--public-key",
            &path(&dir, "public.pem"),
        ]);
        assert!(plain_verify.status.success(), "{profile}");
        assert!(tagged_verify.status.success(), "{profile}");
        assert_eq!(plain_verify.stdout, tagged_verify.stdout);
    }

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn produce_tagged_keeps_the_producer_rejection() {
    let dir = scratch("reject");
    let mut input: serde_json::Value =
        serde_json::from_str(&pask_wire::canonical_example_07().unwrap()).unwrap();
    input["engagement"]
        .as_object_mut()
        .unwrap()
        .remove("contentDigest");
    fs::write(dir.join("input.json"), serde_json::to_vec(&input).unwrap()).unwrap();
    let input_path = path(&dir, "input.json");
    let key_path = path(&dir, "private.pem");
    let output_path = path(&dir, "out.cbor");
    let produce = run(&[
        "produce",
        "--input",
        &input_path,
        "--private-key",
        &key_path,
        "--output",
        &output_path,
    ]);
    let tagged = run(&[
        "produce-tagged",
        "--input",
        &input_path,
        "--private-key",
        &key_path,
        "--output",
        &output_path,
    ]);
    assert_eq!(produce.status.code(), Some(1));
    assert_eq!(tagged.status.code(), Some(1));
    // CI sets a backtrace. The frame names the command function, so the
    // traces differ. The reported error, before that trace, is the check.
    assert_eq!(
        reported_error(&produce.stderr),
        reported_error(&tagged.stderr)
    );
    let stderr = reported_error(&tagged.stderr);
    assert!(
        stderr.contains("invalid producer payload input"),
        "{stderr}"
    );
    assert!(
        stderr.contains("0.7 requires explicit null or SHA-256 contentDigest"),
        "{stderr}"
    );
    assert!(!dir.join("out.cbor").exists());
    let _ = fs::remove_dir_all(dir);
}
