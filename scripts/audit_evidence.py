#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# ===================================================================
# audit_evidence.py - ordinary fail-closed cargo-audit with full evidence.
#
# PE-18 replacement for scripts/audit_exception.py (the temporary, expiring
# RUSTSEC-2026-0620 exception, merged in PR #131). This script has no
# exception path, no ignore list and no clock logic.
#
# v3 (INTAKE-053, PE18-R2A and PE18-R2B): mandatory audit facts are checked
# by type and meaning, not by truthiness, and required provenance is
# collected and checked before the pass/fail decision is finalized.
#
# What it does on every run
# -------------------------
#   1. Runs the unfiltered `cargo audit --json` and the unfiltered text
#      `cargo audit`. Every byte of stdout and stderr of both runs is written
#      to the evidence directory exactly as produced (four files), and the
#      text run's stdout and stderr are printed unchanged.
#   2. Records the audit tool version, the advisory database identity (commit,
#      count, last-updated), the commit (git HEAD and GITHUB_SHA), the
#      Cargo.lock SHA-256, the compiler and cargo versions, both real
#      cargo-audit exit codes (raw, including negative values for signals),
#      and the exit code and stderr of each required provenance command.
#   3. Decides:
#        - PASS only if both audit runs exit 0, the JSON output is a JSON
#          object, database.last-commit is a usable commit-identity string in
#          cargo-audit's syntax (a hex SHA, 40 or 64 hex digits),
#          vulnerabilities.count is a non-Boolean nonnegative integer,
#          vulnerabilities.list is a list whose length equals that count,
#          the count is exactly 0 and the list is empty, and each required
#          provenance command exits 0 with usable non-empty output.
#        - FAIL otherwise, including when cargo cannot be started, when the
#          tool, the network or the advisory database fails, when mandatory
#          evidence is absent, the wrong type, or inconsistent, when required
#          provenance is missing or unusable, or when the two audit runs
#          disagree. Raw audit outputs and the actual cargo-audit exits are
#          always kept.
#   4. Exit status of this script:
#        - 0 on PASS.
#        - On FAIL, the first non-zero raw cargo-audit exit code (JSON run,
#          then text run), mapped to 128+N if cargo-audit was killed by
#          signal N; or 1 if both cargo-audit runs exited 0 but the evidence
#          or required provenance is missing, malformed or inconsistent.
#      Any unexpected internal error is a FAIL with exit 1.
#   An absent GITHUB_SHA is legitimate outside CI and is not required.
#   Warnings (unsound, unmaintained, yanked) are never filtered; they stay in
#   the kept output.
#
# Usage
#   python3 scripts/audit_evidence.py audit --evidence-dir audit-evidence
#   python3 scripts/audit_evidence.py self-test
# ===================================================================

import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

AUDIT_JSON = ["cargo", "audit", "--json"]
AUDIT_TEXT = ["cargo", "audit"]

# cargo-audit records advisory-database identity as a hex SHA (SHA-1, 40
# digits, in the reports retained with this wrapper). SHA-256 (64 digits) is
# also accepted so a later tool revision is not rejected on length alone.
_DB_COMMIT_RE = re.compile(r"\A[0-9a-fA-F]{40}([0-9a-fA-F]{24})?\Z")

# (record key, command, how to store the convenience string field)
PROVENANCE_COMMANDS = (
    ("commit_git_head", ["git", "rev-parse", "HEAD"], "strip"),
    ("cargo_audit_version", ["cargo", "audit", "--version"], "strip"),
    ("rustc_vv", ["rustc", "-vV"], "keep"),
    ("cargo_version", ["cargo", "--version"], "strip"),
)

# Fixed 40-hex identity used only in self-test fixtures (not a real commit).
SELFTEST_DB_COMMIT = "0123456789abcdef0123456789abcdef01234567"


def run(cmd):
    """Run cmd; return (returncode, stdout_bytes, stderr_bytes). Never raises for start failures."""
    try:
        r = subprocess.run(cmd, capture_output=True)
        return r.returncode, r.stdout, r.stderr
    except OSError as e:
        return 127, b"", f"could not start {cmd[0]}: {e}\n".encode()


def shell_status(rc):
    """Map a raw return code (negative = killed by signal) to a shell exit status."""
    if rc is None:
        return 1
    if rc < 0:
        return 128 + (-rc)
    return rc


def is_nonneg_int(value):
    """True only for a non-Boolean nonnegative integer."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def is_usable_db_commit(value):
    """True only for a usable cargo-audit commit-identity string (hex SHA)."""
    return isinstance(value, str) and _DB_COMMIT_RE.fullmatch(value) is not None


def evaluate(rc_json, out_json, rc_text):
    """Return (passed, reasons, report_or_None). Pure; used by audit and self-test.
    out_json is bytes or str: the stdout of `cargo audit --json`."""
    reasons = []
    report = None
    if isinstance(out_json, bytes):
        try:
            text = out_json.decode("utf-8")
        except UnicodeDecodeError:
            text = None
            reasons.append("audit JSON output is not valid UTF-8")
    else:
        text = out_json
    if text is not None:
        if not text.strip():
            reasons.append("audit JSON output is missing (empty)")
        else:
            try:
                parsed = json.loads(text)
            except (json.JSONDecodeError, ValueError):
                reasons.append("audit JSON output is malformed")
            else:
                if isinstance(parsed, dict):
                    report = parsed
                else:
                    reasons.append("audit JSON output is not a JSON object")
    if report is not None:
        db = report.get("database")
        if not isinstance(db, dict) or not is_usable_db_commit(db.get("last-commit")):
            reasons.append("audit JSON has no usable advisory database identity")
        vulns = report.get("vulnerabilities")
        if not isinstance(vulns, dict):
            reasons.append("audit JSON has no usable vulnerabilities section")
        else:
            count = vulns.get("count")
            listed = vulns.get("list")
            count_ok = is_nonneg_int(count)
            list_ok = isinstance(listed, list)
            if not count_ok:
                reasons.append("audit JSON has no usable vulnerability count")
            if not list_ok:
                reasons.append("audit JSON has no usable vulnerabilities list")
            if count_ok and list_ok:
                if len(listed) != count:
                    reasons.append(
                        "audit JSON vulnerability count and list length disagree"
                    )
                elif count != 0:
                    ids = []
                    for v in listed:
                        if isinstance(v, dict):
                            adv = v.get("advisory") if isinstance(v.get("advisory"), dict) else {}
                            pkg = v.get("package") if isinstance(v.get("package"), dict) else {}
                            ids.append(f"{adv.get('id')} {pkg.get('name')} {pkg.get('version')}")
                    reasons.append(f"vulnerabilities found: {count}: " + "; ".join(ids))
    if rc_json != 0:
        reasons.append(f"cargo audit --json exit code {rc_json} (status {shell_status(rc_json)})")
    if rc_text != 0:
        reasons.append(f"cargo audit (text) exit code {rc_text} (status {shell_status(rc_text)})")
    if (rc_json == 0) != (rc_text == 0):
        reasons.append("the JSON and text audit runs disagree")
    return (not reasons), reasons, report


def exit_status(passed, rc_json, rc_text):
    if passed:
        return 0
    for rc in (rc_json, rc_text):
        if rc != 0:
            return shell_status(rc)
    return 1


def collect_provenance(runner=run):
    """Run required provenance commands. Return (items, reasons).

    items maps each record key to command, raw exit, shell status, stdout and
    stderr. reasons is empty only when every command exits 0 with usable
    non-empty output. GITHUB_SHA is not collected here.
    """
    items = {}
    reasons = []
    for key, cmd, _mode in PROVENANCE_COMMANDS:
        rc, out, err = runner(cmd)
        try:
            stdout = out.decode("utf-8")
            stdout_ok = bool(stdout.strip())
        except UnicodeDecodeError:
            stdout = out.decode("utf-8", "replace")
            stdout_ok = False
        stderr = err.decode("utf-8", "replace")
        items[key] = {
            "command": list(cmd),
            "exit_raw": rc,
            "exit_status": shell_status(rc),
            "stdout": stdout,
            "stderr": stderr,
        }
        label = " ".join(cmd)
        if rc != 0:
            reasons.append(f"{label} exit code {rc} (status {shell_status(rc)})")
        elif not stdout_ok:
            reasons.append(f"{label} produced no usable output")
    return items, reasons


def convenience_fields(provenance_items):
    """Existing string fields, derived from provenance stdout."""
    fields = {}
    for key, _cmd, mode in PROVENANCE_COMMANDS:
        stdout = provenance_items.get(key, {}).get("stdout", "")
        fields[key] = stdout.strip() if mode == "strip" else stdout
    return fields


def assemble_decision(passed, reasons, rc_json, rc_text, provenance_items, provenance_reasons, extra=None):
    """Apply provenance to the audit decision and build decision.json content.

    cargo-audit exits stay in their own fields. The wrapper exit still uses
    the existing rule: first non-zero cargo-audit status, or 1 when both
    cargo-audit runs exited 0 but the decision is a fail.
    """
    reasons = list(reasons)
    if provenance_reasons:
        passed = False
        reasons.extend(provenance_reasons)
    status = exit_status(passed, rc_json, rc_text)
    fields = convenience_fields(provenance_items)
    record = {
        "decision": "pass" if passed else "fail",
        "wrapper_exit_status": status,
        "reasons": reasons,
        "cargo_audit_json_exit_raw": rc_json,
        "cargo_audit_text_exit_raw": rc_text,
        "commit_git_head": fields.get("commit_git_head", ""),
        "commit_github_sha": (extra or {}).get("commit_github_sha", os.environ.get("GITHUB_SHA", "")),
        "cargo_lock_sha256": (extra or {}).get("cargo_lock_sha256", ""),
        "cargo_audit_version": fields.get("cargo_audit_version", ""),
        "advisory_database": (extra or {}).get("advisory_database"),
        "warnings": (extra or {}).get("warnings"),
        "rustc_vv": fields.get("rustc_vv", ""),
        "cargo_version": fields.get("cargo_version", ""),
        "captured_files": (extra or {}).get("captured_files", [
            "audit_unfiltered.json",
            "audit_unfiltered.json.stderr",
            "audit_unfiltered.txt",
            "audit_unfiltered.txt.stderr",
        ]),
        "provenance": provenance_items,
    }
    return passed, status, record


def good_provenance_runner(_cmd=None):
    """Self-test runner: every required provenance command succeeds."""
    canned = {
        tuple(["git", "rev-parse", "HEAD"]): (0, b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", b""),
        tuple(["cargo", "audit", "--version"]): (0, b"cargo-audit-audit 0.22.2\n", b""),
        tuple(["rustc", "-vV"]): (0, b"rustc 1.100.1 (test)\n", b""),
        tuple(["cargo", "--version"]): (0, b"cargo 1.100.1 (test)\n", b""),
    }

    def runner(cmd):
        return canned[tuple(cmd)]

    return runner


def patched_provenance_runner(target_cmd, rc, stdout, stderr):
    """Self-test runner: one command is replaced, the others succeed."""
    base = good_provenance_runner()

    def runner(cmd):
        if list(cmd) == list(target_cmd):
            out = stdout if isinstance(stdout, bytes) else stdout.encode()
            err = stderr if isinstance(stderr, bytes) else stderr.encode()
            return rc, out, err
        return base(cmd)

    return runner


def cmd_audit(args):
    ev = pathlib.Path(args.evidence_dir)
    ev.mkdir(parents=True, exist_ok=True)
    rc_json, out_json, err_json = run(AUDIT_JSON)
    rc_text, out_text, err_text = run(AUDIT_TEXT)
    # Complete, unfiltered capture: exact bytes of each stream.
    (ev / "audit_unfiltered.json").write_bytes(out_json)
    (ev / "audit_unfiltered.json.stderr").write_bytes(err_json)
    (ev / "audit_unfiltered.txt").write_bytes(out_text)
    (ev / "audit_unfiltered.txt.stderr").write_bytes(err_text)
    lock = pathlib.Path("Cargo.lock")
    passed, reasons, report = evaluate(rc_json, out_json, rc_text)
    if not lock.is_file():
        passed = False
        reasons.append("Cargo.lock is missing")
    provenance_items, provenance_reasons = collect_provenance()
    extra = {
        "cargo_lock_sha256": hashlib.sha256(lock.read_bytes()).hexdigest() if lock.is_file() else "",
        "advisory_database": (report or {}).get("database"),
        "warnings": (report or {}).get("warnings"),
        "commit_github_sha": os.environ.get("GITHUB_SHA", ""),
        "captured_files": [
            "audit_unfiltered.json",
            "audit_unfiltered.json.stderr",
            "audit_unfiltered.txt",
            "audit_unfiltered.txt.stderr",
        ],
    }
    passed, status, record = assemble_decision(
        passed, reasons, rc_json, rc_text, provenance_items, provenance_reasons, extra=extra
    )
    (ev / "decision.json").write_text(json.dumps(record, indent=2) + "\n")
    line = "=" * 72
    print(f"{line}\nUnfiltered cargo audit (kept in full as evidence)\n{line}", flush=True)
    sys.stdout.flush()
    sys.stdout.buffer.write(out_text)
    sys.stdout.buffer.write(err_text)
    sys.stdout.buffer.flush()
    print(line)
    print("AUDIT PASS" if passed else "AUDIT FAIL")
    for r in record["reasons"]:
        print(f"  - {r}")
    print(f"wrapper exit status: {status}")
    print(line, flush=True)
    return status


def _clean_report():
    return json.dumps({
        "database": {"last-commit": SELFTEST_DB_COMMIT},
        "vulnerabilities": {"count": 0, "list": []},
    })


def _vuln_report():
    return json.dumps({
        "database": {"last-commit": SELFTEST_DB_COMMIT},
        "vulnerabilities": {"count": 1, "list": [
            {"advisory": {"id": "RUSTSEC-2026-0620"},
             "package": {"name": "curve25519-dalek", "version": "4.1.3"}}
        ]},
    })


def _report(last_commit, count, listed):
    body = {"database": {"last-commit": last_commit}, "vulnerabilities": {"count": count, "list": listed}}
    return json.dumps(body)


def cmd_self_test(_args):
    clean = _clean_report()
    vuln = _vuln_report()
    nodb = json.dumps({"vulnerabilities": {"count": 0, "list": []}})
    novulns = json.dumps({"database": {"last-commit": SELFTEST_DB_COMMIT}})
    # (name, rc_json, out_json, rc_text, expect_pass, expect_exit_status)
    cases = [
        ("clean audit", 0, clean, 0, True, 0),
        ("vulnerability present", 1, vuln, 1, False, 1),
        ("vulnerability reported but exit 0 (inconsistent)", 0, vuln, 0, False, 1),
        ("tool missing or network failure, no JSON", 101, "", 101, False, 101),
        ("cargo could not be started", 127, "", 127, False, 127),
        ("cargo-audit killed by signal", -9, "", -9, False, 137),
        ("malformed JSON", 0, "{not json", 0, False, 1),
        ("JSON null", 0, "null", 0, False, 1),
        ("JSON array", 0, "[]", 0, False, 1),
        ("JSON not UTF-8", 0, b"\xff\xfe", 0, False, 1),
        ("no database identity", 0, nodb, 0, False, 1),
        ("no vulnerabilities section", 0, novulns, 0, False, 1),
        ("json ok, text failed", 0, clean, 1, False, 1),
        ("text ok, json failed", 1, clean, 0, False, 1),
        # PE18-R2A: invalid count types
        ("count is null", 0, _report(SELFTEST_DB_COMMIT, None, []), 0, False, 1),
        ("count is true", 0, _report(SELFTEST_DB_COMMIT, True, []), 0, False, 1),
        ("count is a string", 0, _report(SELFTEST_DB_COMMIT, "0", []), 0, False, 1),
        ("count is negative", 0, _report(SELFTEST_DB_COMMIT, -1, []), 0, False, 1),
        ("count is a float", 0, _report(SELFTEST_DB_COMMIT, 0.0, []), 0, False, 1),
        # PE18-R2A: invalid database identity
        ("last-commit is true", 0, _report(True, 0, []), 0, False, 1),
        ("last-commit is null", 0, _report(None, 0, []), 0, False, 1),
        ("last-commit is empty", 0, _report("", 0, []), 0, False, 1),
        ("last-commit is not hex", 0, _report("not-a-commit", 0, []), 0, False, 1),
        # PE18-R2A: inconsistent count and list
        ("count 0 with a non-empty list", 0, _report(SELFTEST_DB_COMMIT, 0, [
            {"advisory": {"id": "X"}, "package": {"name": "n", "version": "1"}}
        ]), 0, False, 1),
        ("count 1 with an empty list", 0, _report(SELFTEST_DB_COMMIT, 1, []), 0, False, 1),
        ("count 2 with a one-item list", 0, _report(SELFTEST_DB_COMMIT, 2, [
            {"advisory": {"id": "X"}, "package": {"name": "n", "version": "1"}}
        ]), 0, False, 1),
        # Exact wrong-type combination called out in INTAKE-053
        ("wrong-type last-commit true and count null", 0, _report(True, None, []), 0, False, 1),
    ]
    bad = 0
    n_eval = 0
    for name, rcj, out, rct, expect_pass, expect_status in cases:
        n_eval += 1
        got_pass = evaluate(rcj, out, rct)[0]
        got_status = exit_status(got_pass, rcj, rct)
        ok = (got_pass == expect_pass) and (got_status == expect_status)
        bad += not ok
        print(f"  {'ok  ' if ok else 'FAIL'} {name}: pass={got_pass} expected={expect_pass}; "
              f"exit={got_status} expected={expect_status}")

    # PE18-R2B: provenance is applied before the decision is finalized, and a
    # failure is written into decision.json. cargo-audit exits stay separate.
    prov_cases = []
    # name, runner, rc_json, out, rc_text, expect_pass, expect_status, expect_decision
    prov_cases.append((
        "provenance present, clean audit, no GITHUB_SHA",
        good_provenance_runner(), 0, clean, 0, True, 0, "pass",
    ))
    prov_cases.append((
        "git rev-parse HEAD failed",
        patched_provenance_runner(["git", "rev-parse", "HEAD"], 128, b"", b"fatal: not a git repository\n"),
        0, clean, 0, False, 1, "fail",
    ))
    prov_cases.append((
        "git rev-parse HEAD empty output",
        patched_provenance_runner(["git", "rev-parse", "HEAD"], 0, b"", b""),
        0, clean, 0, False, 1, "fail",
    ))
    prov_cases.append((
        "cargo audit --version failed",
        patched_provenance_runner(["cargo", "audit", "--version"], 127, b"", b"could not start cargo\n"),
        0, clean, 0, False, 1, "fail",
    ))
    prov_cases.append((
        "rustc -vV empty output",
        patched_provenance_runner(["rustc", "-vV"], 0, b"", b""),
        0, clean, 0, False, 1, "fail",
    ))
    prov_cases.append((
        "cargo --version failed",
        patched_provenance_runner(["cargo", "--version"], 1, b"", b"error: cargo failed\n"),
        0, clean, 0, False, 1, "fail",
    ))

    n_prov = 0
    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)
        for name, runner, rcj, out, rct, expect_pass, expect_status, expect_decision in prov_cases:
            n_prov += 1
            ev = tdir / f"case_{n_prov}"
            ev.mkdir()
            got_pass, reasons, report = evaluate(rcj, out, rct)
            items, prov_reasons = collect_provenance(runner=runner)
            got_pass, got_status, record = assemble_decision(
                got_pass, reasons, rcj, rct, items, prov_reasons,
                extra={"commit_github_sha": "", "advisory_database": (report or {}).get("database")},
            )
            (ev / "decision.json").write_text(json.dumps(record, indent=2) + "\n")
            loaded = json.loads((ev / "decision.json").read_text())
            has_prov = isinstance(loaded.get("provenance"), dict) and loaded["provenance"]
            ok = (
                got_pass == expect_pass
                and got_status == expect_status
                and loaded.get("decision") == expect_decision
                and loaded.get("wrapper_exit_status") == expect_status
                and loaded.get("cargo_audit_json_exit_raw") == rcj
                and loaded.get("cargo_audit_text_exit_raw") == rct
                and loaded.get("commit_github_sha") == ""
                and has_prov
            )
            if expect_decision == "fail":
                ok = ok and loaded.get("decision") == "fail" and loaded.get("reasons")
                # Failure diagnostics: exits and stderr are in the provenance record.
                ok = ok and all(
                    "exit_raw" in rec and "stderr" in rec
                    for rec in loaded["provenance"].values()
                )
            if name.startswith("git rev-parse HEAD failed"):
                gitrec = loaded["provenance"]["commit_git_head"]
                ok = ok and gitrec.get("exit_raw") == 128 and "fatal:" in gitrec.get("stderr", "")
            if name.startswith("git rev-parse HEAD empty"):
                gitrec = loaded["provenance"]["commit_git_head"]
                ok = ok and gitrec.get("exit_raw") == 0 and gitrec.get("stdout") == ""
            bad += not ok
            print(f"  {'ok  ' if ok else 'FAIL'} {name}: pass={got_pass} expected={expect_pass}; "
                  f"exit={got_status} expected={expect_status}; "
                  f"decision={loaded.get('decision')} expected={expect_decision}")

    total = n_eval + n_prov
    print("self-test", "PASS" if not bad else "FAIL",
          f"({total} cases: {n_eval} audit-fact, {n_prov} provenance)")
    return 0 if not bad else 1


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    a = sub.add_parser("audit")
    a.add_argument("--evidence-dir", required=True)
    sub.add_parser("self-test")
    args = p.parse_args()
    try:
        return {"audit": cmd_audit, "self-test": cmd_self_test}[args.command](args)
    except Exception as e:  # fail closed on any unexpected internal error
        print(f"AUDIT FAIL: unexpected internal error: {e!r}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
