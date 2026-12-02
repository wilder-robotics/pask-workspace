#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# ===================================================================
# audit_exception.py - one temporary, expiring cargo-audit exception.
#
# What this is
# ------------
# `cargo audit` reports RUSTSEC-2026-0620 against curve25519-dalek 4.1.3,
# which this workspace resolves only through ed25519-dalek 2.2.0. The
# affected code is the AVX-512 backend, and in 4.1.3 that backend is
# compiled only when the build script detects a nightly compiler (it emits
# `cfg(nightly)`), or when someone forces that cfg by hand. Stable builds
# with no backend or cfg override do not compile it. That is a mitigation
# for these builds, not a fix: the patched release is 5.1.0 or later, and
# the permanent remedy is a separate, separately approved migration.
#
# This script lets exactly that one finding pass, and only while every
# condition below holds. It is NOT an audit-clean result and must never
# be reported as one. Its output says "exception applied under
# conditions".
#
# Conditions, all checked on every run (fail closed)
# --------------------------------------------------
#   1. Before 2026-12-09T23:00:00Z (17:00 America/Chicago). At or after
#      that instant the exception is gone: the plain `cargo audit` runs
#      and its result stands. There is no renewal path in this file. A
#      renewal is a new reviewed change.
#   2. The unfiltered audit found exactly one vulnerability, and it is
#      RUSTSEC-2026-0620 on curve25519-dalek 4.1.3. Any other fatal
#      finding, or an unreadable audit result, fails.
#   3. Cargo.lock has exactly one curve25519-dalek, version 4.1.3 from
#      crates.io, and its only dependent is ed25519-dalek 2.2.0.
#   4. Stable compiler only: `rustc -vV` reports a plain x.y.z release on
#      x86_64-unknown-linux-gnu, rust-toolchain.toml says channel stable,
#      RUSTC_BOOTSTRAP is unset, and no compiler or wrapper override is set.
#   5. No forced backend or cfg: RUSTFLAGS is empty or exactly
#      "-D warnings" (the value the CI toolchain action sets); no other
#      rustflags variable, CARGO_CFG_* variable, build target override,
#      or Cargo config rustflags/rustc/target entry is present; nothing in
#      the environment or Cargo config mentions curve25519 or nightly.
#
# Evidence
# --------
# The unfiltered audit (text and JSON), the advisory database identity,
# tool versions, compiler, flags, commit, Cargo.lock hash, the locked
# curve25519-dalek graph and the decision are written to the evidence
# directory, which CI uploads as an artifact. Warnings (unsound, yanked)
# are not filtered by this script; cargo audit prints them as before.
#
# Testing the expiry
# ------------------
# PASK_AUDIT_EXCEPTION_TEST_NOW (RFC 3339, UTC) can move the clock
# FORWARD for a test. The effective time is the later of the real clock
# and this value, so it can simulate expiry but can never extend the
# exception. `self-test` exercises every rule without the network.
#
# Usage
#   python3 scripts/audit_exception.py self-test
#   python3 scripts/audit_exception.py audit --evidence-dir audit-evidence
#   python3 scripts/audit_exception.py verify-build --target-dir target \
#       --evidence-dir audit-evidence
# Exit codes: 0 pass, 1 fail, 2 usage or environment error.
# ===================================================================

import argparse
import datetime as dt
import glob
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tomllib

ADVISORY = "RUSTSEC-2026-0620"
PACKAGE = "curve25519-dalek"
VERSION = "4.1.3"
VIA_PACKAGE = "ed25519-dalek"
VIA_VERSION = "2.2.0"
EXPIRES_UTC = dt.datetime(2026, 12, 9, 23, 0, 0, tzinfo=dt.timezone.utc)
HOST = "x86_64-unknown-linux-gnu"
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
ALLOWED_RUSTFLAGS = {"", "-D warnings", "-Dwarnings"}
TEST_NOW_VAR = "PASK_AUDIT_EXCEPTION_TEST_NOW"
DENIED_ENV = (
    "RUSTC_BOOTSTRAP",
    "RUSTC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_TARGET",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
)


def utc(text):
    value = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise ValueError("timestamp must carry a UTC offset")
    return value.astimezone(dt.timezone.utc)


def effective_now(real_now, env):
    """The later of the real clock and the test override. Never earlier."""
    override = env.get(TEST_NOW_VAR)
    if not override:
        return real_now
    return max(real_now, utc(override))


def check_expiry(now):
    if now >= EXPIRES_UTC:
        return [f"exception expired at {EXPIRES_UTC.isoformat()} (effective now {now.isoformat()})"]
    return []


def check_audit(report):
    try:
        found = report["vulnerabilities"]["list"]
    except (KeyError, TypeError):
        return ["audit JSON has no vulnerabilities list"]
    if "database" not in report:
        return ["audit JSON has no advisory database identity"]
    problems = []
    if len(found) != 1:
        problems.append(f"expected exactly one vulnerability, found {len(found)}")
    for item in found:
        ident = item.get("advisory", {}).get("id")
        name = item.get("package", {}).get("name")
        version = item.get("package", {}).get("version")
        if (ident, name, version) != (ADVISORY, PACKAGE, VERSION):
            problems.append(f"finding outside the exception: {ident} {name} {version}")
    return problems


def check_lock(lock):
    packages = lock.get("package", [])
    curves = [p for p in packages if p.get("name") == PACKAGE]
    problems = []
    if len(curves) != 1:
        return [f"expected one {PACKAGE} in Cargo.lock, found {len(curves)}"]
    curve = curves[0]
    if curve.get("version") != VERSION or curve.get("source") != CRATES_IO:
        problems.append(f"{PACKAGE} is {curve.get('version')} from {curve.get('source')}")
    dependents = []
    for p in packages:
        for dep in p.get("dependencies", []):
            if dep.split(" ")[0] == PACKAGE:
                dependents.append((p.get("name"), p.get("version")))
    if dependents != [(VIA_PACKAGE, VIA_VERSION)]:
        problems.append(f"{PACKAGE} dependents are {dependents}, expected only {VIA_PACKAGE} {VIA_VERSION}")
    return problems


def check_compiler(rustc_vv, toolchain_text):
    problems = []
    fields = dict(
        line.split(": ", 1) for line in rustc_vv.splitlines() if ": " in line
    )
    release = fields.get("release", "")
    if not re.fullmatch(r"\d+\.\d+\.\d+", release):
        problems.append(f"rustc release '{release}' is not a plain stable release")
    if re.search(r"nightly|beta|dev", rustc_vv):
        problems.append("rustc -vV mentions a non-stable channel")
    if fields.get("host") != HOST:
        problems.append(f"rustc host '{fields.get('host')}' is not {HOST}")
    try:
        channel = tomllib.loads(toolchain_text).get("toolchain", {}).get("channel")
    except tomllib.TOMLDecodeError:
        channel = None
    if channel != "stable":
        problems.append(f"rust-toolchain.toml channel is '{channel}', expected stable")
    return problems


def check_env(env):
    problems = []
    flags = " ".join(env.get("RUSTFLAGS", "").split())
    if flags not in ALLOWED_RUSTFLAGS:
        problems.append(f"RUSTFLAGS '{flags}' is outside the allowed set")
    for name in DENIED_ENV:
        if name in env:
            problems.append(f"{name} is set")
    for name, value in env.items():
        if name == TEST_NOW_VAR:
            continue
        if name.startswith("CARGO_TARGET_") and name.endswith("_RUSTFLAGS"):
            problems.append(f"{name} is set")
        if name.startswith("CARGO_CFG_"):
            problems.append(f"{name} is set")
        if re.search(r"curve25519|nightly", name + "=" + value, re.IGNORECASE):
            problems.append(f"environment variable {name} mentions curve25519 or nightly")
    return problems


def check_cargo_config(texts):
    problems = []
    for path, text in texts.items():
        if re.search(r"curve25519|nightly", text, re.IGNORECASE):
            problems.append(f"{path} mentions curve25519 or nightly")
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            problems.append(f"{path} is not valid TOML")
            continue
        build = data.get("build", {})
        for key in ("rustflags", "rustc", "rustc-wrapper", "rustc-workspace-wrapper", "target"):
            if key in build:
                problems.append(f"{path} sets build.{key}")
        for table, values in data.get("target", {}).items():
            if isinstance(values, dict) and "rustflags" in values:
                problems.append(f"{path} sets target.{table}.rustflags")
        for table, values in data.get("profile", {}).items():
            if isinstance(values, dict) and "rustflags" in values:
                problems.append(f"{path} sets profile.{table}.rustflags")
    return problems


def decide(report, lock, rustc_vv, toolchain_text, env, config_texts, now):
    problems = []
    problems += check_expiry(now)
    problems += check_audit(report)
    problems += check_lock(lock)
    problems += check_compiler(rustc_vv, toolchain_text)
    problems += check_env(env)
    problems += check_cargo_config(config_texts)
    return problems


def cargo_config_texts(root):
    paths = []
    home = pathlib.Path(os.environ.get("CARGO_HOME", pathlib.Path.home() / ".cargo"))
    paths += [home / "config.toml", home / "config"]
    here = pathlib.Path(root).resolve()
    for directory in [here, *here.parents]:
        paths += [directory / ".cargo" / "config.toml", directory / ".cargo" / "config"]
    return {str(p): p.read_text() for p in paths if p.is_file()}


def run(cmd, out_path=None):
    result = subprocess.run(cmd, capture_output=True, text=True)
    combined = result.stdout + result.stderr
    if out_path:
        pathlib.Path(out_path).write_text(combined)
    return result.returncode, result.stdout, combined


def banner(text):
    line = "=" * 72
    print(f"{line}\n{text}\n{line}", flush=True)


def cmd_audit(args):
    evidence = pathlib.Path(args.evidence_dir)
    evidence.mkdir(parents=True, exist_ok=True)
    if not pathlib.Path("Cargo.lock").is_file():
        print("Cargo.lock is missing", file=sys.stderr)
        return 2
    real_now = dt.datetime.now(dt.timezone.utc)
    now = effective_now(real_now, os.environ)

    record = {
        "advisory": ADVISORY,
        "package": f"{PACKAGE} {VERSION}",
        "via": f"{VIA_PACKAGE} {VIA_VERSION}",
        "expires_utc": EXPIRES_UTC.isoformat(),
        "real_now_utc": real_now.isoformat(),
        "effective_now_utc": now.isoformat(),
        "commit": run(["git", "rev-parse", "HEAD"])[1].strip(),
        "cargo_lock_sha256": hashlib.sha256(pathlib.Path("Cargo.lock").read_bytes()).hexdigest(),
        "rustc_vv": run(["rustc", "-vV"])[1],
        "cargo_version": run(["cargo", "--version"])[1].strip(),
        "cargo_audit_version": run(["cargo", "audit", "--version"])[1].strip(),
        "rust_toolchain_toml": pathlib.Path("rust-toolchain.toml").read_text()
        if pathlib.Path("rust-toolchain.toml").is_file()
        else "",
        "flag_environment": {
            k: v
            for k, v in sorted(os.environ.items())
            if k in DENIED_ENV
            or k == "RUSTFLAGS"
            or k.startswith("CARGO_CFG_")
            or (k.startswith("CARGO_TARGET_") and k.endswith("_RUSTFLAGS"))
        },
    }

    # The unfiltered audit always runs first and is always kept.
    rc_json, out_json, _ = run(["cargo", "audit", "--json"])
    (evidence / "audit_unfiltered.json").write_text(out_json)
    rc_text, _, text = run(
        ["cargo", "audit", "--no-fetch"], evidence / "audit_unfiltered.txt"
    )
    banner("Unfiltered cargo audit (kept in full as evidence)")
    print(text, flush=True)
    run(
        ["cargo", "tree", "--locked", "--workspace", "--all-features", "--target", "all",
         "-e", "normal,build", "-i", PACKAGE],
        evidence / "cargo_tree_curve25519.txt",
    )
    run(
        ["cargo", "tree", "--locked", "--workspace", "--all-features", "--target", "all",
         "-e", "features", "-i", PACKAGE],
        evidence / "cargo_tree_curve25519_features.txt",
    )

    try:
        report = json.loads(out_json)
        record["advisory_database"] = report.get("database")
    except json.JSONDecodeError:
        report = None

    def finish(code, decision, problems=()):
        record["decision"] = decision
        record["problems"] = list(problems)
        (evidence / "decision.json").write_text(json.dumps(record, indent=2) + "\n")
        return code

    if report is None or rc_json not in (0, 1) or rc_text not in (0, 1):
        banner("FAIL: cargo audit did not produce a usable result (tool or database failure)")
        return finish(1, "fail: audit tool or database failure")

    if check_expiry(now):
        banner(
            f"FAIL: the {ADVISORY} exception expired at {EXPIRES_UTC.isoformat()}.\n"
            "The plain audit result above stands. There is no automatic renewal."
        )
        return finish(rc_text if rc_text else 0, "expired: plain audit result stands")

    if rc_json == 0 and not report["vulnerabilities"]["list"]:
        banner(f"No vulnerability found. The {ADVISORY} exception was not used.")
        return finish(0, "pass: exception not used")

    problems = decide(
        report,
        tomllib.loads(pathlib.Path("Cargo.lock").read_text()),
        record["rustc_vv"],
        record["rust_toolchain_toml"],
        dict(os.environ),
        cargo_config_texts("."),
        now,
    )
    if problems:
        banner("FAIL: exception conditions not met; the plain audit result stands")
        for p in problems:
            print(f"  - {p}")
        return finish(1, "fail: conditions not met", problems)

    rc_ex, _, text_ex = run(
        ["cargo", "audit", "--no-fetch", "--ignore", ADVISORY],
        evidence / "audit_with_exception.txt",
    )
    print(text_ex, flush=True)
    if rc_ex != 0:
        banner("FAIL: the audit still fails with only this one exception applied")
        return finish(1, "fail: audit fails with exception applied")
    banner(
        f"EXCEPTION APPLIED UNDER CONDITIONS: {ADVISORY} on {PACKAGE} {VERSION}\n"
        f"via {VIA_PACKAGE} {VIA_VERSION}, stable builds only, expires {EXPIRES_UTC.isoformat()}.\n"
        "This is NOT an audit-clean result. The dependency is NOT patched."
    )
    return finish(0, "pass: exception applied under conditions")


def cmd_verify_build(args):
    target = pathlib.Path(args.target_dir)
    # Build-script stdout: `build/<pkg>-<hash>/output` in the classic layout,
    # `build/<pkg>/<hash>/run/stdout` in the newer build-dir layout.
    outputs = sorted(
        set(glob.glob(str(target / "**" / "build" / f"{PACKAGE}-*" / "output"), recursive=True))
        | set(glob.glob(str(target / "**" / "build" / PACKAGE / "*" / "run" / "stdout"), recursive=True))
    )
    lines = []
    failed = not outputs
    for path in outputs:
        cfgs = [l for l in pathlib.Path(path).read_text().splitlines() if "rustc-cfg" in l]
        lines.append(f"{path}: {cfgs}")
        if any(l.strip() in ("cargo:rustc-cfg=nightly", "cargo::rustc-cfg=nightly") for l in cfgs):
            failed = True
            lines.append(f"  FAIL: {path} enabled cfg(nightly), which compiles the affected backend")
    if not outputs:
        lines.append(f"FAIL: no {PACKAGE} build-script output under {target}")
    report = "\n".join(lines) + "\n"
    print(report, flush=True)
    if args.evidence_dir:
        pathlib.Path(args.evidence_dir).mkdir(parents=True, exist_ok=True)
        (pathlib.Path(args.evidence_dir) / "curve25519_build_cfg.txt").write_text(report)
    return 1 if failed else 0


def cmd_self_test(_args):
    good_report = {
        "database": {"last-commit": "test"},
        "vulnerabilities": {
            "found": True,
            "count": 1,
            "list": [{"advisory": {"id": ADVISORY}, "package": {"name": PACKAGE, "version": VERSION}}],
        },
    }
    good_lock = {
        "package": [
            {"name": PACKAGE, "version": VERSION, "source": CRATES_IO},
            {"name": VIA_PACKAGE, "version": VIA_VERSION, "source": CRATES_IO,
             "dependencies": [PACKAGE, "sha2 0.10.9"]},
            {"name": "pask-wire", "version": "0.2.0", "dependencies": [VIA_PACKAGE]},
        ]
    }
    good_vv = f"rustc 1.100.1 (20ddd0171 2026-11-25)\nrelease: 1.100.1\nhost: {HOST}\n"
    good_tc = '[toolchain]\nchannel = "stable"\n'
    good_env = {"RUSTFLAGS": "-D warnings", "PATH": "/usr/bin"}
    before = dt.datetime(2026, 12, 2, 18, 0, tzinfo=dt.timezone.utc)

    def variant(**kw):
        base = dict(report=good_report, lock=good_lock, rustc_vv=good_vv,
                    toolchain_text=good_tc, env=good_env, config_texts={}, now=before)
        base.update(kw)
        return decide(**base)

    extra = json.loads(json.dumps(good_report))
    extra["vulnerabilities"]["list"].append(
        {"advisory": {"id": "RUSTSEC-2099-0001"}, "package": {"name": "other", "version": "1.0.0"}})
    other_version = json.loads(json.dumps(good_report))
    other_version["vulnerabilities"]["list"][0]["package"]["version"] = "4.1.2"
    lock_second_path = json.loads(json.dumps(good_lock))
    lock_second_path["package"].append({"name": "x25519-dalek", "version": "2.0.1", "dependencies": [PACKAGE]})
    lock_v5 = json.loads(json.dumps(good_lock))
    lock_v5["package"].append({"name": PACKAGE, "version": "5.0.0", "source": CRATES_IO})

    cases = [
        ("in scope, before expiry", variant(), True),
        ("one second before expiry", variant(now=EXPIRES_UTC - dt.timedelta(seconds=1)), True),
        ("exactly at expiry", variant(now=EXPIRES_UTC), False),
        ("after expiry", variant(now=EXPIRES_UTC + dt.timedelta(days=1)), False),
        ("test clock moves forward past expiry",
         variant(now=effective_now(before, {TEST_NOW_VAR: "2026-12-09T23:00:00Z"})), False),
        ("test clock cannot move backward",
         variant(now=effective_now(EXPIRES_UTC + dt.timedelta(hours=1), {TEST_NOW_VAR: "2026-12-01T00:00:00Z"})), False),
        ("second vulnerability", variant(report=extra), False),
        ("different curve version", variant(report=other_version), False),
        ("missing database identity", variant(report={"vulnerabilities": good_report["vulnerabilities"]}), False),
        ("unreadable report", variant(report={}), False),
        ("second dependency path", variant(lock=lock_second_path), False),
        ("two curve versions in lock", variant(lock=lock_v5), False),
        ("nightly compiler", variant(rustc_vv=good_vv.replace("1.100.1\n", "1.101.0-nightly\n")), False),
        ("beta compiler", variant(rustc_vv=good_vv.replace("1.100.1\n", "1.101.0-beta.3\n")), False),
        ("other host", variant(rustc_vv=good_vv.replace(HOST, "aarch64-apple-darwin")), False),
        ("toolchain file not stable", variant(toolchain_text='[toolchain]\nchannel = "nightly"\n'), False),
        ("forced cfg nightly", variant(env={"RUSTFLAGS": "--cfg nightly"}), False),
        ("forced backend cfg", variant(env={"RUSTFLAGS": '--cfg curve25519_dalek_backend="simd"'}), False),
        ("extra rustflag", variant(env={"RUSTFLAGS": "-D warnings -C target-cpu=native"}), False),
        ("RUSTC_BOOTSTRAP", variant(env={"RUSTC_BOOTSTRAP": "1"}), False),
        ("encoded rustflags", variant(env={"CARGO_ENCODED_RUSTFLAGS": "-Dwarnings"}), False),
        ("target rustflags", variant(env={"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "-Dwarnings"}), False),
        ("CARGO_CFG override", variant(env={"CARGO_CFG_CURVE25519_DALEK_BACKEND": "simd"}), False),
        ("rustc wrapper", variant(env={"RUSTC_WRAPPER": "sccache"}), False),
        ("cargo config rustflags", variant(config_texts={"c": '[build]\nrustflags = ["-Dwarnings"]\n'}), False),
        ("cargo config target rustflags",
         variant(config_texts={"c": '[target.x86_64-unknown-linux-gnu]\nrustflags = ["-Dwarnings"]\n'}), False),
        ("cargo config mentions backend",
         variant(config_texts={"c": '# curve25519_dalek_backend\n'}), False),
        ("empty RUSTFLAGS", variant(env={"RUSTFLAGS": ""}), True),
        ("RUSTFLAGS unset", variant(env={}), True),
    ]
    failures = 0
    for name, problems, expect_pass in cases:
        ok = (not problems) == expect_pass
        failures += not ok
        verdict = "pass" if not problems else "fail"
        print(f"{'ok  ' if ok else 'BAD '} {name}: decision {verdict}; expected {'pass' if expect_pass else 'fail'}")
    if failures:
        print(f"self-test FAILED: {failures} case(s) did not behave as expected")
        return 1
    print(f"self-test passed: {len(cases)} cases")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    audit = sub.add_parser("audit")
    audit.add_argument("--evidence-dir", required=True)
    build = sub.add_parser("verify-build")
    build.add_argument("--target-dir", default="target")
    build.add_argument("--evidence-dir")
    sub.add_parser("self-test")
    args = parser.parse_args()
    return {"audit": cmd_audit, "verify-build": cmd_verify_build, "self-test": cmd_self_test}[
        args.command
    ](args)


if __name__ == "__main__":
    sys.exit(main())
